import re
import time
import requests
from bs4 import BeautifulSoup
from typing import Optional, Dict, Tuple
from urllib.parse import urljoin, urlparse
import logging
from playwright.sync_api import sync_playwright, TimeoutError as PlaywrightTimeout

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class LoginEngine:
    """Handles web application login with CSRF token extraction and fallback mechanisms"""
    
    def __init__(self, config: Dict):
        self.config = config
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': config.get('login', {}).get('user_agent', 
                'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36')
        })
        self.timeout = config.get('login', {}).get('timeout_seconds', 30)
        self.max_retries = config.get('login', {}).get('max_retries', 3)
        
        # Load CSRF patterns
        csrf_config = config.get('csrf', {})
        self.csrf_patterns = csrf_config.get('patterns', [
            'csrf_token', 'csrf', 'authenticity_token', '_token', 'csrfmiddlewaretoken'
        ])
        self.meta_tag = csrf_config.get('meta_tag', 'meta[name="csrf-token"]')
        self.csrf_header = csrf_config.get('header_name', 'X-CSRF-Token')

    def login(self, login_url: str, username: str, password: str, 
              use_browser_fallback: bool = True) -> Optional[Dict]:
        """
        Perform login with automatic CSRF token handling.
        Falls back to browser automation if standard request fails.
        """
        logger.info(f"Attempting login to: {login_url}")
        
        # Try standard HTTP login first
        result = self._login_http(login_url, username, password)
        
        if result:
            return result
        
        # Fallback to browser automation if enabled
        if use_browser_fallback:
            logger.info("HTTP login failed, attempting browser-based login...")
            result = self._login_browser(login_url, username, password)
            
            if result:
                return result
        
        logger.error("All login attempts failed")
        return None

    def _login_http(self, login_url: str, username: str, password: str) -> Optional[Dict]:
        """Perform login using standard HTTP requests"""
        try:
            # Step 1: Get initial page to extract CSRF token
            logger.debug(f"Fetching initial page: {login_url}")
            response = self.session.get(login_url, timeout=self.timeout, allow_redirects=True)
            
            if response.status_code != 200:
                logger.warning(f"Failed to get login page. Status: {response.status_code}")
                return None
            
            # Step 2: Extract CSRF token
            csrf_token = self._extract_csrf_token(response.text, response.cookies)
            logger.debug(f"CSRF token found: {csrf_token[:20] if csrf_token else 'None'}...")
            
            # Step 3: Prepare login data
            login_data = {
                'username': username,
                'password': password
            }
            
            # Add CSRF token to data if found
            if csrf_token:
                login_data['csrf_token'] = csrf_token
                login_data['csrfmiddlewaretoken'] = csrf_token
                login_data['authenticity_token'] = csrf_token
                login_data['_token'] = csrf_token
                
                # Also add to headers if required
                self.session.headers[self.csrf_header] = csrf_token
            
            # Step 4: Determine form action URL
            form_action = self._extract_form_action(response.text, login_url)
            logger.debug(f"Form action URL: {form_action}")
            
            # Step 5: Perform login POST
            logger.info(f"Submitting login credentials for user: {username}")
            login_response = self.session.post(
                form_action,
                data=login_data,
                timeout=self.timeout,
                allow_redirects=True
            )
            
            # Step 6: Verify login success
            if self._verify_login_success(login_response):
                logger.info(f"Login successful for user: {username}")
                
                # Extract session data
                return {
                    'cookies': self.session.cookies.get_dict(),
                    'headers': dict(self.session.headers),
                    'response_text': login_response.text[:1000],
                    'status_code': login_response.status_code,
                    'final_url': login_response.url
                }
            else:
                logger.warning(f"Login verification failed for user: {username}")
                # Check if we got a redirect to a protected page
                if login_response.history:
                    for resp in login_response.history:
                        if 'dashboard' in resp.url.lower() or 'home' in resp.url.lower():
                            logger.info("Redirected to dashboard - likely success despite verification")
                            return self._extract_session_data()
                
                return None
                
        except requests.RequestException as e:
            logger.error(f"HTTP login error: {e}")
            return None
        except Exception as e:
            logger.error(f"Unexpected error during HTTP login: {e}")
            return None

    def _login_browser(self, login_url: str, username: str, password: str) -> Optional[Dict]:
        """Perform login using Playwright browser automation for JavaScript-heavy sites"""
        try:
            with sync_playwright() as p:
                # Launch browser
                browser_config = self.config.get('browser', {})
                browser = p.chromium.launch(
                    headless=browser_config.get('headless', True)
                )
                
                context = browser.new_context(
                    viewport={
                        'width': browser_config.get('viewport_width', 1920),
                        'height': browser_config.get('viewport_height', 1080)
                    }
                )
                page = context.new_page()
                
                # Navigate to login page
                logger.info(f"Browser navigating to: {login_url}")
                page.goto(login_url, timeout=self.timeout * 1000)
                
                # Wait for login form to be present
                try:
                    page.wait_for_selector('input[type="text"], input[type="email"], input[name="username"], input[name="email"]', 
                                         timeout=5000)
                except PlaywrightTimeout:
                    # Try alternative selectors
                    page.wait_for_selector('form', timeout=5000)
                
                # Fill in username/email
                username_selectors = ['input[name="username"]', 'input[type="text"]', 
                                    'input[type="email"]', 'input[name="email"]', 'input[id*="user"]']
                for selector in username_selectors:
                    try:
                        page.fill(selector, username)
                        break
                    except:
                        continue
                
                # Fill in password
                password_selectors = ['input[name="password"]', 'input[type="password"]']
                for selector in password_selectors:
                    try:
                        page.fill(selector, password)
                        break
                    except:
                        continue
                
                # Click login button
                login_selectors = ['button[type="submit"]', 'input[type="submit"]', 
                                 'button:has-text("Login")', 'button:has-text("Sign In")']
                for selector in login_selectors:
                    try:
                        page.click(selector)
                        break
                    except:
                        continue
                
                # Wait for navigation/response
                time.sleep(2)
                page.wait_for_load_state('networkidle', timeout=10000)
                
                # Verify login success by checking URL or page content
                current_url = page.url
                if self._verify_browser_login_success(page, current_url):
                    logger.info(f"Browser login successful for user: {username}")
                    
                    # Extract cookies and headers
                    cookies = {cookie['name']: cookie['value'] for cookie in context.cookies()}
                    
                    # Get page content for any tokens
                    content = page.content()
                    
                    browser.close()
                    
                    return {
                        'cookies': cookies,
                        'headers': {'User-Agent': 'Mozilla/5.0 (compatible; VAPT-Bot/1.0)'},
                        'response_text': content[:1000],
                        'status_code': 200,
                        'final_url': current_url
                    }
                else:
                    browser.close()
                    logger.warning("Browser login verification failed")
                    return None
                    
        except Exception as e:
            logger.error(f"Browser login error: {e}")
            return None

    def _extract_csrf_token(self, html: str, cookies) -> Optional[str]:
        """Extract CSRF token from HTML using multiple strategies"""
        soup = BeautifulSoup(html, 'lxml')
        
        # Strategy 1: Check for meta tags
        meta_token = soup.select_one('meta[name="csrf-token"]')
        if meta_token and meta_token.get('content'):
            return meta_token['content']
        
        # Strategy 2: Check for input fields with CSRF-related names
        for pattern in self.csrf_patterns:
            for input_tag in soup.find_all('input', attrs={'name': re.compile(pattern, re.I)}):
                value = input_tag.get('value')
                if value:
                    return value
            
            # Check for hidden inputs with CSRF in any attribute
            for input_tag in soup.find_all('input', {'type': 'hidden'}):
                if any(pattern in str(input_tag.get('name', '')).lower() for pattern in self.csrf_patterns):
                    value = input_tag.get('value')
                    if value:
                        return value
        
        # Strategy 3: Check for JavaScript variables
        js_patterns = [
            r'csrf_token\s*=\s*["\']([^"\']+)["\']',
            r'csrfToken\s*:\s*["\']([^"\']+)["\']',
            r'authenticity_token\s*=\s*["\']([^"\']+)["\']'
        ]
        for pattern in js_patterns:
            match = re.search(pattern, html, re.I)
            if match:
                return match.group(1)
        
        # Strategy 4: Check cookies for CSRF token
        if cookies:
            for cookie_name in ['csrf_token', 'csrf', 'csrftoken']:
                if cookie_name in cookies:
                    return cookies[cookie_name]
        
        # Strategy 5: Last resort - check for any input with "token" in name
        for input_tag in soup.find_all('input', attrs={'name': re.compile(r'token', re.I)}):
            value = input_tag.get('value')
            if value:
                return value
        
        return None

    def _extract_form_action(self, html: str, base_url: str) -> str:
        """Extract form action URL or default to base URL"""
        soup = BeautifulSoup(html, 'lxml')
        form = soup.find('form')
        
        if form and form.get('action'):
            action = form['action']
            # Handle relative URLs
            if action.startswith('/'):
                parsed_base = urlparse(base_url)
                action = f"{parsed_base.scheme}://{parsed_base.netloc}{action}"
            elif not action.startswith('http'):
                action = urljoin(base_url, action)
            return action
        
        # If no action found, use the login URL itself
        return base_url

    def _verify_login_success(self, response) -> bool:
        """Verify if login was successful based on response"""
        # Check for common success indicators
        success_indicators = [
            'dashboard', 'home', 'welcome', 'account', 'profile',
            'logout', 'signout', 'settings'
        ]
        
        # Check if redirected to a protected page
        if response.history:
            for resp in response.history:
                url_lower = resp.url.lower()
                for indicator in success_indicators:
                    if indicator in url_lower:
                        return True
                if resp.status_code == 302:
                    return True
        
        # Check response URL
        url_lower = response.url.lower()
        if any(indicator in url_lower for indicator in success_indicators):
            return True
        
        # Check response text for failure indicators
        failure_indicators = [
            'invalid', 'incorrect', 'failed', 'error', 'wrong',
            'try again', 'password', 'credentials'
        ]
        response_text = response.text.lower()
        for indicator in failure_indicators:
            if indicator in response_text:
                return False
        
        # Check for session cookies
        if response.cookies:
            session_cookie_patterns = ['session', 'auth', 'token', 'cookie', 'sid']
            for cookie_name in response.cookies.keys():
                if any(pattern in cookie_name.lower() for pattern in session_cookie_patterns):
                    return True
        
        # If status code is 200 or 302, assume success (but verify further)
        if response.status_code in [200, 302]:
            # Check if we're still on login page (likely failure)
            if 'login' in response.url.lower():
                return False
            return True
        
        return False

    def _verify_browser_login_success(self, page, current_url: str) -> bool:
        """Verify browser-based login success"""
        # Check URL for success indicators
        url_lower = current_url.lower()
        if any(indicator in url_lower for indicator in ['dashboard', 'home', 'welcome']):
            return True
        
        # Check page content
        content = page.content().lower()
        failure_indicators = ['invalid', 'incorrect', 'failed', 'error']
        if any(indicator in content for indicator in failure_indicators):
            return False
        
        # Check if we're still on login page
        if 'login' in url_lower:
            # Check if there's an error message
            if page.is_visible('text=Invalid') or page.is_visible('text=Error'):
                return False
            # If we see the login form again, likely failed
            if page.is_visible('input[type="password"]'):
                return False
        
        return True

    def _extract_session_data(self) -> Dict:
        """Extract current session data from the requests session"""
        return {
            'cookies': self.session.cookies.get_dict(),
            'headers': dict(self.session.headers),
            'status_code': 200,
            'final_url': self.session.get('https://httpbin.org/get').url if hasattr(self.session, 'url') else None
        }