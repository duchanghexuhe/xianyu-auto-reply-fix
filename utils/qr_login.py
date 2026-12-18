#!/usr/bin/env python3
"""
闲鱼扫码登录工具
基于API接口实现二维码生成和Cookie获取（参照myfish-main项目）
"""

import os
import asyncio
import base64
import time
import uuid
import json
import re
from io import BytesIO
from random import random
from typing import Optional, Dict, Any
import httpx
import qrcode
import qrcode.constants
from loguru import logger
import hashlib
from urllib.parse import urlparse

from utils.image_utils import image_manager
from utils.browser_state_store import extract_flat_cookie_dict, inspect_storage_state_summary
from utils.browser_engine import (
    get_async_playwright_factory,
    get_profile_dir,
    launch_account_persistent_context,
    promote_temp_profile,
)


def generate_headers():
    """生成请求头"""
    return {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
        'Accept': 'application/json, text/plain, */*',
        'Accept-Language': 'zh-CN,zh;q=0.9,en;q=0.8',
        'Accept-Encoding': 'gzip, deflate, br',
        'Connection': 'keep-alive',
        'Sec-Fetch-Dest': 'empty',
        'Sec-Fetch-Mode': 'cors',
        'Sec-Fetch-Site': 'same-origin',
        'Referer': 'https://passport.goofish.com/',
        'Origin': 'https://passport.goofish.com',
    }


class GetLoginParamsError(Exception):
    """获取登录参数错误"""


class GetLoginQRCodeError(Exception):
    """获取登录二维码失败"""


class NotLoginError(Exception):
    """未登录错误"""


class QRLoginSession:
    """二维码登录会话"""

    def __init__(self, session_id: str):
        self.session_id = session_id
        self.status = 'waiting'  # waiting, scanned, success, expired, cancelled, verification_required
        self.qr_code_url = None
        self.qr_content = None
        self.cookies = {}
        self.unb = None
        self.created_time = time.time()
        self.expire_time = 300  # 5分钟过期
        self.params = {}  # 存储登录参数
        self.verification_url = None  # 风控验证URL
        self.screenshot_path = None  # 风控验证截图
        self.verification_task = None  # 风控验证页面保持任务
        self.success_source = None  # 登录成功来源: api/browser/browser_qr
        self.storage_state: Optional[Dict[str, Any]] = None  # 完整浏览器多域上下文状态
        self.browser_qr_task: Optional[asyncio.Task] = None  # Playwright扫码登录后台任务
        self.qr_ready_event: asyncio.Event = asyncio.Event()
        self.qr_init_error: Optional[str] = None

    def is_expired(self) -> bool:
        """检查是否过期"""
        return time.time() - self.created_time > self.expire_time

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            'session_id': self.session_id,
            'status': self.status,
            'qr_code_url': self.qr_code_url,
            'created_time': self.created_time,
            'is_expired': self.is_expired()
        }


class QRLoginManager:
    """二维码登录管理器"""

    def __init__(self):
        self.sessions: Dict[str, QRLoginSession] = {}
        self.headers = generate_headers()
        self.host = "https://passport.goofish.com"
        self.api_mini_login = f"{self.host}/mini_login.htm"
        self.api_generate_qr = f"{self.host}/newlogin/qrcode/generate.do"
        self.api_scan_status = f"{self.host}/newlogin/qrcode/query.do"
        self.api_h5_tk = "https://h5api.m.goofish.com/h5/mtop.gaia.nodejs.gaia.idle.data.gw.v2.index.get/1.0/"
        
        # 配置代理（如果需要的话，取消注释并修改代理地址）
        # self.proxy = "http://127.0.0.1:7890"
        self.proxy = None
        
        # 配置超时时间
        self.timeout = httpx.Timeout(connect=30.0, read=60.0, write=30.0, pool=60.0)

    def _cookie_marshal(self, cookies: dict) -> str:
        """将Cookie字典转换为字符串"""
        return "; ".join([f"{k}={v}" for k, v in cookies.items()])

    def _build_browser_cookies(self, target_url: str, cookies: Dict[str, str]) -> list[Dict[str, Any]]:
        """将API会话中的Cookie转换为Playwright可用格式"""
        browser_cookies = []
        parsed = urlparse(target_url or self.host)
        target_origin = f"{parsed.scheme or 'https'}://{parsed.netloc or 'passport.goofish.com'}"

        for name, value in (cookies or {}).items():
            if not name or value is None:
                continue
            browser_cookies.append({
                'name': name,
                'value': str(value),
                'url': target_origin,
            })

        return browser_cookies

    def _normalize_cookie_dict(self, cookies: Any) -> Dict[str, str]:
        """将不同形式的Cookie数据统一转换为字典"""
        if isinstance(cookies, dict) or hasattr(cookies, 'items'):
            return {
                str(name): str(value)
                for name, value in cookies.items()
                if name and value is not None
            }

        normalized = {}
        for cookie in cookies or []:
            if not isinstance(cookie, dict):
                continue
            name = cookie.get('name')
            value = cookie.get('value')
            if name and value is not None:
                normalized[str(name)] = str(value)
        return normalized

    def _merge_session_cookies(self, session: QRLoginSession, cookies: Any):
        """合并Cookie到会话中"""
        cookie_dict = self._normalize_cookie_dict(cookies)
        if not cookie_dict:
            return

        session.cookies.update(cookie_dict)
        if cookie_dict.get('unb'):
            session.unb = cookie_dict['unb']

    def _has_completed_login_cookies(self, cookie_dict: Dict[str, str]) -> bool:
        """基于关键Cookie判断是否已经完成登录"""
        if not cookie_dict.get('unb'):
            return False

        companion_keys = ('cookie2', 'havana_lgc2_77', '_tb_token_', 'sgcookie')
        return any(cookie_dict.get(key) for key in companion_keys)

    def _is_logged_in_url(self, url: str) -> bool:
        """判断URL是否已经跳转到登录后的页面"""
        current_url = str(url or '')
        if not current_url:
            return False

        if 'www.goofish.com/im' in current_url:
            return True

        return (
            'goofish.com' in current_url and
            'passport.goofish.com' not in current_url and
            'mini_login' not in current_url and
            '/iv/' not in current_url
        )

    def _mark_session_success(
        self,
        session: QRLoginSession,
        cookies: Any,
        source: str,
        require_complete_cookies: bool = False
    ) -> bool:
        """统一的会话成功收口，避免多条链路重复覆盖状态"""
        if not session:
            return False

        self._merge_session_cookies(session, cookies)

        has_success_cookie = bool(session.cookies.get('unb'))
        has_complete_cookies = self._has_completed_login_cookies(session.cookies)
        if not has_success_cookie:
            return False
        if require_complete_cookies and not has_complete_cookies:
            return False

        was_success = session.status == 'success'
        session.status = 'success'
        session.success_source = session.success_source or source

        if not was_success:
            logger.info(
                f"扫码登录成功（来源: {source}）: {session.session_id}, "
                f"UNB: {session.unb}"
            )

        return True

    async def _context_cookie_dict(self, context) -> Dict[str, str]:
        """提取浏览器上下文中的Cookie字典"""
        cookies = await context.cookies()
        return self._normalize_cookie_dict(cookies)

    async def _probe_browser_login_success(self, session: QRLoginSession, page, context) -> bool:
        """在浏览器侧兜底判断验证是否已经完成"""
        current_url = page.url
        cookie_dict = await self._context_cookie_dict(context)
        cookies_ready = self._has_completed_login_cookies(cookie_dict)
        url_ready = self._is_logged_in_url(current_url)

        if cookies_ready and url_ready:
            logger.info(
                f"扫码登录浏览器侧检测成功（当前页）: {session.session_id}, URL: {current_url}"
            )
            return self._mark_session_success(session, cookie_dict, 'browser', require_complete_cookies=True)

        if not cookies_ready:
            return False

        probe_page = None
        try:
            probe_page = await context.new_page()
            await probe_page.goto('https://www.goofish.com/im', wait_until='domcontentloaded', timeout=30000)
            await probe_page.wait_for_timeout(1500)

            probe_url = probe_page.url
            probe_cookie_dict = await self._context_cookie_dict(context)
            im_root = await probe_page.query_selector('.rc-virtual-list-holder-inner')
            has_im_root = im_root is not None

            if self._is_logged_in_url(probe_url):
                logger.info(
                    f"扫码登录浏览器侧探测成功: {session.session_id}, "
                    f"probe_url: {probe_url}, has_im_root: {has_im_root}"
                )
                return self._mark_session_success(session, probe_cookie_dict, 'browser', require_complete_cookies=True)
        except Exception as e:
            logger.debug(f"扫码登录浏览器侧探测未确认成功: {session.session_id}, 错误: {e}")
        finally:
            if probe_page:
                try:
                    await probe_page.close()
                except Exception:
                    pass

        return False

    async def _launch_verification_page(self, session_id: str):
        """在服务端打开验证页面并截取二维码，保持原始会话存活"""
        session = self.sessions.get(session_id)
        if not session or not session.verification_url:
            return

        playwright = None
        browser = None
        context = None
        page = None

        try:
            from playwright.async_api import async_playwright

            logger.info(f"开始打开扫码登录验证页面: {session_id}")
            playwright = await async_playwright().start()
            browser = await playwright.chromium.launch(
                headless=True,
                args=[
                    '--no-sandbox',
                    '--disable-setuid-sandbox',
                    '--disable-dev-shm-usage',
                    '--disable-gpu',
                    '--lang=zh-CN',
                ]
            )
            context = await browser.new_context(
                viewport={'width': 540, 'height': 960},
                locale='zh-CN',
                user_agent='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
                ignore_https_errors=False,
                extra_http_headers={
                    'Accept-Language': 'zh-CN,zh;q=0.9,en;q=0.8'
                }
            )

            browser_cookies = self._build_browser_cookies(session.verification_url, session.cookies)
            if browser_cookies:
                await context.add_cookies(browser_cookies)

            page = await context.new_page()
            await page.goto(session.verification_url, wait_until='domcontentloaded', timeout=60000)
            await page.wait_for_timeout(2500)

            screenshot_bytes = await page.screenshot(full_page=True)
            if screenshot_bytes:
                screenshot_path = image_manager.save_image(screenshot_bytes)
                if screenshot_path:
                    if session.screenshot_path and session.screenshot_path != screenshot_path:
                        image_manager.delete_image(session.screenshot_path)
                    session.screenshot_path = screenshot_path
                    logger.info(f"扫码登录验证截图已保存: {session_id}, 路径: {screenshot_path}")
                else:
                    logger.warning(f"扫码登录验证截图保存失败: {session_id}")
            else:
                logger.warning(f"扫码登录验证截图为空: {session_id}")

            while True:
                current_session = self.sessions.get(session_id)
                if not current_session:
                    break
                if current_session.status == 'success':
                    logger.info(f"扫码登录验证页检测到会话已成功: {session_id}")
                    break
                if current_session.status not in {'verification_required', 'scanned', 'waiting', 'processing'}:
                    break

                if await self._probe_browser_login_success(current_session, page, context):
                    break

                await page.wait_for_timeout(3000)

        except asyncio.CancelledError:
            logger.info(f"扫码登录验证页面任务已取消: {session_id}")
            raise
        except Exception as e:
            logger.error(f"打开扫码登录验证页面失败: {session_id}, 错误: {e}")
        finally:
            try:
                if page:
                    await page.close()
            except Exception:
                pass
            try:
                if context:
                    await context.close()
            except Exception:
                pass
            try:
                if browser:
                    await browser.close()
            except Exception:
                pass
            try:
                if playwright:
                    await playwright.stop()
            except Exception:
                pass

            latest_session = self.sessions.get(session_id)
            if latest_session:
                latest_session.verification_task = None

            logger.info(f"扫码登录验证页面已关闭: {session_id}")

    def _ensure_verification_task(self, session: QRLoginSession):
        """确保风控验证页面任务只启动一次"""
        task = session.verification_task
        if task and not task.done():
            return
        session.verification_task = asyncio.create_task(self._launch_verification_page(session.session_id))

    def _cleanup_session_assets(self, session: QRLoginSession):
        """清理会话关联的截图和后台任务"""
        task = session.verification_task
        if task and not task.done():
            task.cancel()
        session.verification_task = None

        browser_task = session.browser_qr_task
        if browser_task and not browser_task.done():
            browser_task.cancel()
        session.browser_qr_task = None

        if session.screenshot_path:
            image_manager.delete_image(session.screenshot_path)
            session.screenshot_path = None

    @staticmethod
    def _render_qr_code_data_url(qr_content: str) -> str:
        """将二维码内容渲染为 data:image/png;base64,..."""
        qr = qrcode.QRCode(
            version=5,
            error_correction=qrcode.constants.ERROR_CORRECT_L,
            box_size=10,
            border=2,
        )
        qr.add_data(qr_content)
        qr.make()
        qr_img = qr.make_image()
        buffer = BytesIO()
        qr_img.save(buffer, format='PNG')
        qr_base64 = base64.b64encode(buffer.getvalue()).decode('ascii')
        return f"data:image/png;base64,{qr_base64}"

    def _evict_stale_browser_sessions(self, max_active: int = 2):
        """清理已过期或过多的浏览器扫码会话，避免容器内堆积 Chromium 进程"""
        self.cleanup_expired_sessions()
        active_browser_sessions = [
            (sid, s) for sid, s in self.sessions.items()
            if s.browser_qr_task and not s.browser_qr_task.done()
        ]
        if len(active_browser_sessions) >= max_active:
            active_browser_sessions.sort(key=lambda item: item[1].created_time)
            to_evict = active_browser_sessions[: len(active_browser_sessions) - max_active + 1]
            for sid, sess in to_evict:
                logger.info(f"清理旧的浏览器扫码会话以释放资源: {sid}")
                sess.status = 'expired'
                self._cleanup_session_assets(sess)

    async def _try_switch_to_qr_tab(self, page) -> None:
        """尝试在闲鱼登录页/iframe中切换到二维码登录标签"""
        qr_selectors = [
            '.icon-qrcode',
            '.qrcode-login-tab-item',
            '.login-switch-tab .icon-qrcode',
            '[class*="qrcode-tab"]',
            '[class*="qr-switch"]',
            'text=扫码登录',
            'text=立即登录',
        ]
        targets = [page] + list(page.frames)
        for frame in targets:
            for selector in qr_selectors:
                try:
                    el = await frame.query_selector(selector)
                    if el and await el.is_visible():
                        await el.click(timeout=2000)
                        await asyncio.sleep(0.5)
                        return
                except Exception:
                    continue

    async def _try_screenshot_qr_element(self, page) -> Optional[str]:
        """当未能通过网络拦截拿到 codeContent 时，直接截取页面上的二维码元素"""
        qr_img_selectors = [
            '.qrcode-img canvas',
            '.qrcode-img img',
            '#qrcode-img canvas',
            '#qrcode-img img',
            'canvas[class*="qr"]',
            'img[src*="qrcode"]',
        ]
        targets = list(page.frames) + [page]
        for frame in targets:
            for selector in qr_img_selectors:
                try:
                    el = await frame.query_selector(selector)
                    if el and await el.is_visible():
                        png_bytes = await el.screenshot(timeout=3000)
                        if png_bytes and len(png_bytes) > 200:
                            b64 = base64.b64encode(png_bytes).decode('ascii')
                            return f"data:image/png;base64,{b64}"
                except Exception:
                    continue
        return None

    async def _run_browser_qr_login(self, session_id: str):
        """使用 Playwright 打开官方闲鱼登录页进行扫码登录，完整捕获多域 Cookie 与 storage_state"""
        session = self.sessions.get(session_id)
        if not session:
            return

        playwright = None
        context = None
        page = None
        temp_profile_id = f"_qr_{session_id[:12]}"
        temp_profile_dir = get_profile_dir(temp_profile_id)
        login_succeeded_unb: Optional[str] = None

        confirmed_at: Optional[float] = None
        need_verification_screenshot = False
        navigated_im_after_confirm = False

        try:
            async_playwright_factory, engine_name = get_async_playwright_factory()

            logger.info(f"开始启动 {engine_name} 官方扫码登录会话: {session_id}")
            playwright = await async_playwright_factory().start()

            proxy_cfg = {'server': self.proxy} if self.proxy else None
            context = await launch_account_persistent_context(
                playwright,
                temp_profile_id,
                engine_name=engine_name,
                proxy=proxy_cfg,
                viewport={'width': 1280, 'height': 800},
                seed_from_storage_state=False,
            )

            async def _on_response(response):
                nonlocal confirmed_at, need_verification_screenshot
                url = response.url or ''
                if 'newlogin/qrcode/generate.do' in url:
                    try:
                        payload = await response.json()
                        data = payload.get('content', {}).get('data', {}) if isinstance(payload, dict) else {}
                        code_content = data.get('codeContent')
                        if code_content and not session.qr_code_url:
                            session.qr_content = code_content
                            session.qr_code_url = self._render_qr_code_data_url(code_content)
                            session.status = 'waiting'
                            session.qr_ready_event.set()
                            logger.info(f"Playwright 扫码登录成功拦截官方二维码: {session_id}")
                    except Exception as e:
                        logger.debug(f"解析 generate.do 响应失败: {session_id}, {e}")
                elif 'newlogin/qrcode/query.do' in url:
                    try:
                        payload = await response.json()
                        data = payload.get('content', {}).get('data', {}) if isinstance(payload, dict) else {}
                        qr_status = str(data.get('qrCodeStatus') or '').upper()
                        if qr_status == 'SCANED':
                            if session.status == 'waiting':
                                session.status = 'scanned'
                                logger.info(f"Playwright 扫码登录：二维码已扫描，等待确认: {session_id}")
                        elif qr_status == 'CONFIRMED':
                            if data.get('iframeRedirect') is True:
                                session.status = 'verification_required'
                                session.verification_url = data.get('iframeRedirectUrl')
                                session.expire_time = max(session.expire_time, 600)
                                need_verification_screenshot = True
                                logger.warning(
                                    f"Playwright 扫码登录：账号触发二次验证: {session_id}, "
                                    f"URL: {session.verification_url}"
                                )
                            else:
                                if confirmed_at is None:
                                    confirmed_at = time.time()
                                    logger.info(
                                        f"Playwright 扫码登录：手机已确认，等待官方回调与长效Cookie落盘: {session_id}"
                                    )
                        elif qr_status == 'EXPIRED':
                            if session.status not in {'success', 'verification_required'} and confirmed_at is None:
                                session.status = 'expired'
                                logger.info(f"Playwright 扫码登录：二维码已过期: {session_id}")
                        elif qr_status in {'CANCELED', 'CANCELLED'}:
                            if session.status not in {'success', 'verification_required'} and confirmed_at is None:
                                session.status = 'cancelled'
                                logger.info(f"Playwright 扫码登录：用户取消登录: {session_id}")
                    except Exception as e:
                        logger.debug(f"解析 query.do 响应失败: {session_id}, {e}")

            context.on('response', _on_response)
            page = await context.new_page()

            # 打开官方 IM 页面，自动触发 passport.goofish.com 登录弹窗
            try:
                await page.goto('https://www.goofish.com/im', wait_until='domcontentloaded', timeout=30000)
            except Exception as nav_e:
                logger.warning(f"Playwright 扫码登录打开 www.goofish.com/im 超时/异常，尝试直达登录页: {nav_e}")

            # 等待 generate.do 拦截到二维码
            try:
                await asyncio.wait_for(session.qr_ready_event.wait(), timeout=6.0)
            except asyncio.TimeoutError:
                await self._try_switch_to_qr_tab(page)
                try:
                    await asyncio.wait_for(session.qr_ready_event.wait(), timeout=4.0)
                except asyncio.TimeoutError:
                    # 降级：直接访问官方 mini_login.htm（qrCodeFirst=true）
                    mini_url = (
                        f"{self.api_mini_login}?lang=zh_cn&appName=xianyu&appEntrance=web"
                        f"&styleType=vertical&bizParams=&notLoadSsoView=false&notKeepLogin=false"
                        f"&isMobile=false&qrCodeFirst=true&fromSite=77"
                        f"&redirectUrl=https%3A%2F%2Fwww.goofish.com%2Fim"
                    )
                    logger.info(f"Playwright 扫码登录切换至 mini_login.htm 获取二维码: {session_id}")
                    try:
                        await page.goto(mini_url, wait_until='domcontentloaded', timeout=25000)
                    except Exception as mini_e:
                        logger.warning(f"打开 mini_login.htm 异常: {mini_e}")
                    try:
                        await asyncio.wait_for(session.qr_ready_event.wait(), timeout=6.0)
                    except asyncio.TimeoutError:
                        # 最后兜底：直接截取页面二维码元素
                        data_url = await self._try_screenshot_qr_element(page)
                        if data_url:
                            session.qr_code_url = data_url
                            session.status = 'waiting'
                            session.qr_ready_event.set()
                            logger.info(f"Playwright 扫码登录通过元素截图获取二维码: {session_id}")
                        else:
                            session.qr_init_error = "未能在官方页面捕获到登录二维码"
                            session.qr_ready_event.set()
                            return

            # 主等待循环：保持浏览器存活直至登录成功/过期/取消
            im_settled_at: Optional[float] = None
            while True:
                current_session = self.sessions.get(session_id)
                if not current_session:
                    break
                if current_session.status in {'expired', 'cancelled', 'success'}:
                    break
                if current_session.is_expired():
                    current_session.status = 'expired'
                    break

                if need_verification_screenshot:
                    need_verification_screenshot = False
                    try:
                        await asyncio.sleep(2.0)
                        screenshot_bytes = await page.screenshot(full_page=True)
                        if screenshot_bytes:
                            screenshot_path = image_manager.save_image(screenshot_bytes)
                            if screenshot_path:
                                if current_session.screenshot_path and current_session.screenshot_path != screenshot_path:
                                    image_manager.delete_image(current_session.screenshot_path)
                                current_session.screenshot_path = screenshot_path
                                logger.info(
                                    f"Playwright 扫码登录二次验证截图已保存: {session_id}, 路径: {screenshot_path}"
                                )
                    except Exception as shot_e:
                        logger.warning(f"Playwright 扫码登录截取二次验证页面失败: {shot_e}")

                # 检查浏览器上下文是否已完成登录
                raw_cookies = await context.cookies()
                flat_cookies = extract_flat_cookie_dict(raw_cookies)
                has_login = self._has_completed_login_cookies(flat_cookies)
                has_havana = bool(flat_cookies.get('havana_lgc2_77'))
                has_mh5tk = bool(flat_cookies.get('_m_h5_tk'))
                on_im_page = self._is_logged_in_url(page.url)

                if confirmed_at is not None or has_login:
                    if confirmed_at is None:
                        confirmed_at = time.time()
                    elapsed_since_confirm = time.time() - confirmed_at

                    # 如果确认后超过 3 秒还没跳回 www.goofish.com/im，在同一上下文中主动访问以补齐 IM/MTOP Cookie
                    if not on_im_page and elapsed_since_confirm >= 3.0 and not navigated_im_after_confirm:
                        navigated_im_after_confirm = True
                        try:
                            logger.info(
                                f"Playwright 扫码登录确认后主动跳转 www.goofish.com/im 以完成业务Cookie初始化: {session_id}"
                            )
                            await page.goto('https://www.goofish.com/im', wait_until='domcontentloaded', timeout=25000)
                            await asyncio.sleep(2.0)
                        except Exception as goto_e:
                            logger.warning(f"确认后跳转 www.goofish.com/im 异常: {goto_e}")
                        continue

                    if on_im_page and im_settled_at is None:
                        im_settled_at = time.time()

                    # 满足以下任一条件即可收口导出完整 storage_state：
                    # 1. 已在 IM 页且同时拿到了 havana_lgc2_77 + _m_h5_tk + 核心 Cookie
                    # 2. 已在 IM 页等待 >= 4 秒且核心 Cookie 已就绪
                    # 3. 确认后已等待 >= 12 秒且核心 Cookie 已就绪
                    ready_to_finish = False
                    if has_login and on_im_page and has_havana and has_mh5tk:
                        ready_to_finish = True
                    elif has_login and im_settled_at is not None and (time.time() - im_settled_at) >= 4.0:
                        ready_to_finish = True
                    elif has_login and elapsed_since_confirm >= 12.0:
                        ready_to_finish = True

                    if ready_to_finish:
                        storage_state = await context.storage_state()
                        final_flat = extract_flat_cookie_dict(storage_state)
                        summary = inspect_storage_state_summary(storage_state)
                        logger.info(
                            f"Playwright 扫码登录完整会话已导出: {session_id}, "
                            f"summary={summary}"
                        )
                        current_session.storage_state = storage_state
                        if self._mark_session_success(
                            current_session,
                            final_flat,
                            'browser_qr',
                            require_complete_cookies=True,
                        ):
                            login_succeeded_unb = current_session.unb
                            break

                await asyncio.sleep(0.8)

        except asyncio.CancelledError:
            logger.info(f"Playwright 扫码登录任务已取消: {session_id}")
            raise
        except Exception as e:
            logger.error(f"Playwright 扫码登录异常: {session_id}, 错误: {e}")
            if session and not session.qr_ready_event.is_set():
                session.qr_init_error = str(e)
                session.qr_ready_event.set()
        finally:
            for obj, method in ((page, 'close'), (context, 'close'), (playwright, 'stop')):
                if obj is not None:
                    try:
                        await asyncio.wait_for(getattr(obj, method)(), timeout=5.0)
                    except Exception:
                        pass
            if login_succeeded_unb:
                promote_temp_profile(temp_profile_dir, login_succeeded_unb)
            else:
                import shutil
                shutil.rmtree(temp_profile_dir, ignore_errors=True)
            latest = self.sessions.get(session_id)
            if latest:
                latest.browser_qr_task = None
            logger.info(f"Playwright 扫码登录浏览器已关闭: {session_id}")

    async def _get_mh5tk(self, session: QRLoginSession) -> dict:
        """获取m_h5_tk和m_h5_tk_enc"""
        data = {"bizScene": "home"}
        data_str = json.dumps(data, separators=(',', ':'))
        t = str(int(time.time() * 1000))
        app_key = "34839810"

        # 先发一次 GET 请求，获取 cookie 中的 m_h5_tk
        async with httpx.AsyncClient(timeout=self.timeout, follow_redirects=True, proxy=self.proxy) as client:
            try:
                resp = await client.get(self.api_h5_tk, headers=self.headers)
                cookies = {k: v for k, v in resp.cookies.items()}
                session.cookies.update(cookies)

                m_h5_tk = cookies.get("m_h5_tk", "")
                token = m_h5_tk.split("_")[0] if "_" in m_h5_tk else ""

                # 生成签名
                sign_input = f"{token}&{t}&{app_key}&{data_str}"
                sign = hashlib.md5(sign_input.encode()).hexdigest()

                # 构造最终请求参数
                params = {
                    "jsv": "2.7.2",
                    "appKey": app_key,
                    "t": t,
                    "sign": sign,
                    "v": "1.0",
                    "type": "originaljson",
                    "dataType": "json",
                    "timeout": 20000,
                    "api": "mtop.gaia.nodejs.gaia.idle.data.gw.v2.index.get",
                    "data": data_str,
                }

                # 发请求正式获取数据，确保 token 有效
                await client.post(self.api_h5_tk, params=params, headers=self.headers, cookies=session.cookies)

                return cookies
            except httpx.ConnectTimeout:
                logger.error("获取m_h5_tk时连接超时")
                raise
            except httpx.ReadTimeout:
                logger.error("获取m_h5_tk时读取超时")
                raise
            except httpx.ConnectError:
                logger.error("获取m_h5_tk时连接错误")
                raise

    async def _get_login_params(self, session: QRLoginSession) -> dict:
        """获取二维码登录时需要的表单参数"""
        params = {
            "lang": "zh_cn",
            "appName": "xianyu",
            "appEntrance": "web",
            "styleType": "vertical",
            "bizParams": "",
            "notLoadSsoView": False,
            "notKeepLogin": False,
            "isMobile": False,
            "qrCodeFirst": False,
            "stie": 77,
            "rnd": random(),
        }

        async with httpx.AsyncClient(follow_redirects=True, timeout=self.timeout, proxy=self.proxy) as client:
            try:
                resp = await client.get(
                    self.api_mini_login,
                    params=params,
                    cookies=session.cookies,
                    headers=self.headers,
                )

                # 正则匹配需要的json数据
                pattern = r"window\.viewData\s*=\s*(\{.*?\});"
                match = re.search(pattern, resp.text)
                if match:
                    json_string = match.group(1)
                    view_data = json.loads(json_string)
                    data = view_data.get("loginFormData")
                    if data:
                        data["umidTag"] = "SERVER"
                        session.params.update(data)
                        return data
                    else:
                        raise GetLoginParamsError("未找到loginFormData")
                else:
                    raise GetLoginParamsError("获取登录参数失败")
            except httpx.ConnectTimeout:
                logger.error("获取登录参数时连接超时")
                raise
            except httpx.ReadTimeout:
                logger.error("获取登录参数时读取超时")
                raise
            except httpx.ConnectError:
                logger.error("获取登录参数时连接错误")
                raise
    
    async def generate_qr_code(self) -> Dict[str, Any]:
        """生成二维码（默认走 Playwright 官方扫码页以获取完整长效 Cookie，失败自动降级到 API 模式）"""
        qr_mode = os.getenv('XIANYU_QR_LOGIN_MODE', 'browser').strip().lower()
        if qr_mode != 'api':
            browser_result = await self._generate_qr_code_browser()
            if browser_result.get('success'):
                return browser_result
            logger.warning(
                f"Playwright 官方扫码登录初始化失败，自动降级为 API 扫码模式: "
                f"{browser_result.get('message', '未知原因')}"
            )
        return await self._generate_qr_code_api()

    async def _generate_qr_code_browser(self) -> Dict[str, Any]:
        """方案 B：通过 Playwright 打开官方页面生成二维码并保持上下文直至登录完成"""
        session_id = str(uuid.uuid4())
        session = QRLoginSession(session_id)
        try:
            self._evict_stale_browser_sessions(max_active=2)
            self.sessions[session_id] = session
            session.browser_qr_task = asyncio.create_task(self._run_browser_qr_login(session_id))

            await asyncio.wait_for(session.qr_ready_event.wait(), timeout=25.0)

            if session.qr_code_url and not session.qr_init_error:
                return {
                    'success': True,
                    'session_id': session_id,
                    'qr_code_url': session.qr_code_url,
                    'mode': 'browser',
                }

            err_msg = session.qr_init_error or '未能获取官方二维码'
            self._cleanup_session_assets(session)
            self.sessions.pop(session_id, None)
            return {'success': False, 'message': err_msg}
        except asyncio.TimeoutError:
            self._cleanup_session_assets(session)
            self.sessions.pop(session_id, None)
            return {'success': False, 'message': 'Playwright 打开官方扫码页超时'}
        except Exception as e:
            self._cleanup_session_assets(session)
            self.sessions.pop(session_id, None)
            return {'success': False, 'message': str(e)}

    async def _generate_qr_code_api(self) -> Dict[str, Any]:
        """兼容降级：纯 API 方式生成二维码"""
        try:
            # 创建新的会话
            session_id = str(uuid.uuid4())
            session = QRLoginSession(session_id)

            # 1. 获取m_h5_tk
            await self._get_mh5tk(session)
            logger.info(f"获取m_h5_tk成功: {session_id}")

            # 2. 获取登录参数
            login_params = await self._get_login_params(session)
            logger.info(f"获取登录参数成功: {session_id}")

            # 3. 生成二维码
            async with httpx.AsyncClient(follow_redirects=True, timeout=self.timeout, proxy=self.proxy) as client:
                resp = await client.get(
                    self.api_generate_qr,
                    params=login_params,
                    headers=self.headers
                )
                logger.debug(f"[调试] 获取二维码接口原始响应: {resp.text}")

                try:
                    results = resp.json()
                    logger.debug(f"[调试] 获取二维码接口解析后: {json.dumps(results, ensure_ascii=False)}")
                except Exception as e:
                    logger.exception("二维码接口返回不是JSON")
                    raise GetLoginQRCodeError(f"二维码接口返回异常: {resp.text}")

                if results.get("content", {}).get("success") == True:
                    # 更新会话参数
                    session.params.update({
                        "t": results["content"]["data"]["t"],
                        "ck": results["content"]["data"]["ck"],
                    })

                    # 获取二维码内容
                    qr_content = results["content"]["data"]["codeContent"]
                    session.qr_content = qr_content

                    # 生成二维码图片（base64格式）
                    qr = qrcode.QRCode(
                        version=5,
                        error_correction=qrcode.constants.ERROR_CORRECT_L,
                        box_size=10,
                        border=2,
                    )
                    qr.add_data(qr_content)
                    qr.make()

                    # 将二维码转换为base64
                    from io import BytesIO
                    import base64

                    qr_img = qr.make_image()
                    buffer = BytesIO()
                    qr_img.save(buffer, format='PNG')
                    qr_base64 = base64.b64encode(buffer.getvalue()).decode()
                    qr_data_url = f"data:image/png;base64,{qr_base64}"

                    session.qr_code_url = qr_data_url
                    session.status = 'waiting'

                    # 保存会话
                    self.sessions[session_id] = session

                    # 启动状态检查任务
                    asyncio.create_task(self._monitor_qr_status(session_id))

                    logger.info(f"二维码生成成功: {session_id}")
                    return {
                        'success': True,
                        'session_id': session_id,
                        'qr_code_url': qr_data_url
                    }
                else:
                    raise GetLoginQRCodeError("获取登录二维码失败")

        except httpx.ConnectTimeout as e:
            logger.error(f"连接超时: {e}")
            return {'success': False, 'message': f'连接超时，请检查网络或尝试使用代理'}
        except httpx.ReadTimeout as e:
            logger.error(f"读取超时: {e}")
            return {'success': False, 'message': f'读取超时，服务器响应过慢'}
        except httpx.ConnectError as e:
            logger.error(f"连接错误: {e}")
            return {'success': False, 'message': f'连接错误，请检查网络或代理设置'}
        except Exception as e:
            logger.exception("二维码生成过程中发生异常")
            return {'success': False, 'message': f'生成二维码失败: {str(e)}'}
    
    async def _poll_qrcode_status(self, session: QRLoginSession) -> httpx.Response:
        """获取二维码扫描状态"""
        async with httpx.AsyncClient(follow_redirects=True, timeout=self.timeout, proxy=self.proxy) as client:
            resp = await client.post(
                self.api_scan_status,
                data=session.params,
                cookies=session.cookies,
                headers=self.headers,
            )
            return resp

    async def _monitor_qr_status(self, session_id: str):
        """监控二维码状态"""
        try:
            session = self.sessions.get(session_id)
            if not session:
                return

            logger.info(f"开始监控二维码状态: {session_id}")

            # 监控登录状态
            max_wait_time = 300  # 5分钟
            start_time = time.time()

            while time.time() - start_time < max_wait_time:
                try:
                    # 检查会话是否还存在
                    if session_id not in self.sessions:
                        break
                    if session.status == 'success':
                        logger.info(f"扫码登录API轮询检测到会话已成功: {session_id}")
                        break

                    # 轮询二维码状态
                    resp = await self._poll_qrcode_status(session)
                    if session.status == 'success':
                        logger.info(f"扫码登录API轮询响应返回前，会话已由其他链路成功: {session_id}")
                        break
                    qrcode_status = (
                        resp.json()
                        .get("content", {})
                        .get("data", {})
                        .get("qrCodeStatus")
                    )

                    if qrcode_status == "CONFIRMED":
                        # 登录确认
                        if (
                            resp.json()
                            .get("content", {})
                            .get("data", {})
                            .get("iframeRedirect")
                            is True
                        ):
                            # 账号被风控，需要手机验证
                            session.status = 'verification_required'
                            iframe_url = (
                                resp.json()
                                .get("content", {})
                                .get("data", {})
                                .get("iframeRedirectUrl")
                            )
                            session.verification_url = iframe_url
                            session.expire_time = max(session.expire_time, 600)
                            self._merge_session_cookies(session, resp.cookies)
                            self._ensure_verification_task(session)
                            logger.warning(f"账号被风控，需要手机验证: {session_id}, URL: {iframe_url}")
                            await asyncio.sleep(0.8)
                            continue
                        else:
                            # 登录成功
                            if self._mark_session_success(session, resp.cookies, 'api'):
                                break
                            logger.warning(f"扫码登录API返回成功状态，但关键Cookie不足: {session_id}")

                    elif qrcode_status == "NEW":
                        # 二维码未被扫描，继续轮询
                        continue

                    elif qrcode_status == "EXPIRED":
                        # 二维码已过期
                        if session.status == 'verification_required':
                            logger.info(f"二维码已过期，但会话已进入验证流程，继续等待: {session_id}")
                        else:
                            session.status = 'expired'
                            logger.info(f"二维码已过期: {session_id}")
                            break

                    elif qrcode_status == "SCANED":
                        # 二维码已被扫描，等待确认
                        if session.status == 'waiting':
                            session.status = 'scanned'
                            logger.info(f"二维码已扫描，等待确认: {session_id}")
                    else:
                        # 用户取消确认
                        if session.status == 'verification_required':
                            logger.info(f"扫码状态 {qrcode_status}，但验证流程仍在进行，继续等待: {session_id}")
                        else:
                            session.status = 'cancelled'
                            logger.info(f"用户取消登录: {session_id}")
                            break

                    await asyncio.sleep(0.8)  # 每0.8秒检查一次

                except Exception as e:
                    logger.error(f"监控二维码状态异常: {e}")
                    await asyncio.sleep(2)

            # 超时处理
            if session.status not in ['success', 'expired', 'cancelled', 'verification_required']:
                session.status = 'expired'
                logger.info(f"二维码监控超时，标记为过期: {session_id}")

        except Exception as e:
            logger.error(f"监控二维码状态失败: {e}")
            if session_id in self.sessions:
                self.sessions[session_id].status = 'expired'
    
    def get_session_status(self, session_id: str) -> Dict[str, Any]:
        """获取会话状态"""
        session = self.sessions.get(session_id)
        if not session:
            return {'status': 'not_found'}

        if session.is_expired() and session.status != 'success':
            session.status = 'expired'

        result = {
            'status': session.status,
            'session_id': session_id
        }
        logger.info(f"获取会话状态: {result}")
        # 如果需要验证，返回验证URL
        if session.status == 'verification_required':
            result['verification_url'] = session.verification_url
            result['screenshot_path'] = session.screenshot_path
            result['message'] = '账号被风控，需要扫码验证' if session.screenshot_path else '账号被风控，正在准备验证二维码'

        # 如果登录成功，返回Cookie信息
        if session.status == 'success' and session.cookies and session.unb:
            result['cookies'] = self._cookie_marshal(session.cookies)
            result['unb'] = session.unb

        return result

    def cleanup_expired_sessions(self):
        """清理过期会话"""
        expired_sessions = []
        for session_id, session in self.sessions.items():
            if session.is_expired():
                expired_sessions.append(session_id)

        for session_id in expired_sessions:
            self._cleanup_session_assets(self.sessions[session_id])
            del self.sessions[session_id]
            logger.info(f"清理过期会话: {session_id}")

    def get_session_cookies(self, session_id: str) -> Optional[Dict[str, Any]]:
        """获取会话Cookie（含可选的完整 Playwright storage_state）"""
        session = self.sessions.get(session_id)
        if session and session.status == 'success':
            result: Dict[str, Any] = {
                'cookies': self._cookie_marshal(session.cookies),
                'unb': session.unb,
                'source': session.success_source,
            }
            if session.storage_state:
                result['storage_state'] = session.storage_state
            return result
        return None

# 全局二维码登录管理器实例
qr_login_manager = QRLoginManager()
