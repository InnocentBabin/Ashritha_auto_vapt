import re
import time
import json
from typing import Dict, List, Set, Optional, Tuple
from urllib.parse import urlparse, urljoin, parse_qs
import requests
from bs4 import BeautifulSoup
from collections import deque
import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from playwright.sync_api import sync_playwright, TimeoutError as PlaywrightTimeout

from endpoint_storage import EndpointStorage
from js_analyzer import JSAnalyzer
from form_analyzer import FormAnalyzer

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class ReconEngine:
    """Core recon engine for discovering endpoints, forms, and JavaScript files"""
    
    def __init__(self, config: Dict, storage: EndpointStorage, session):
        self.config = config
        self.storage = storage
        self.session = session
        self.recon_config = config.get('recon', {})
        
        self.max_depth = self.recon_config.get('max_depth', 5)
        self.max_pages = self.recon_config.get('max_pages', 1000)
        self.concurrent_requests = self.recon_config.get('concurrent_requests', 10)
        self.ignore_extensions = self.recon_config.get('ignore_extensions', [])
        self.priority_endpoints = self.recon_config.get('priority_endpoints', [])
        
        # State
        self.visited_urls: Set[str] = set()
        self.discovered_urls: Set[str] = set()
        self.queue = deque()
        self.js_files_found: Set[str] = set()  # Track JS files
        
        # Initialize analyzers
        self.js_analyzer = JSAnalyzer(config, storage)
        self.form_analyzer = FormAnalyzer(config, storage)

    def discover(self, start_url: str) -> Dict:
        """Start the discovery process"""
        logger.info(f"🚀 Starting reconnaissance on: {start_url}")
        
        # Add priority endpoints to queue
        for endpoint in self.priority_endpoints:
            priority_url = urljoin(start_url, endpoint)
            if priority_url not in self.discovered_urls:
                self.queue.append((priority_url, 0))
                self.discovered_urls.add(priority_url)
        
        # Add start URL
        if start_url not in self.discovered_urls:
            self.queue.append((start_url, 0))
            self.discovered_urls.add(start_url)
        
        # Process queue
        with ThreadPoolExecutor(max_workers=self.concurrent_requests) as executor:
            futures = []
            
            while self.queue and len(self.visited_urls) < self.max_pages:
                url, depth = self.queue.popleft()
                
                if url in self.visited_urls:
                    continue
                
                # Skip ignored extensions
                if self._should_ignore(url):
                    continue
                
                # Submit for processing
                future = executor.submit(self._process_url, url, depth)
                futures.append(future)
                
                # Limit concurrent requests
                if len(futures) >= self.concurrent_requests * 2:
                    # Wait for some to complete
                    for f in as_completed(futures[:self.concurrent_requests]):
                        try:
                            f.result()
                        except Exception as e:
                            logger.error(f"Error processing URL: {e}")
                    futures = futures[self.concurrent_requests:]
        
        # Process remaining futures
        for future in as_completed(futures):
            try:
                future.result()
            except Exception as e:
                logger.error(f"Error in future: {e}")
        
        # Save all data
        self.storage.save()
        
        # Generate report
        report = self.storage.generate_report()
        
        # Save report
        report_file = self.storage.storage_config.get('report_file', 'output/reports/recon_report.json')
        try:
            with open(report_file, 'w', encoding='utf-8') as f:
                json.dump({
                    'report': report,
                    'metadata': {
                        'total_urls_visited': len(self.visited_urls),
                        'total_urls_discovered': len(self.discovered_urls),
                        'js_files_analyzed': self.js_analyzer.stats['total_files'],
                        'secrets_found': self.js_analyzer.stats['secrets_found'],
                        'timestamp': time.time()
                    }
                }, f, indent=2)
            logger.info(f"Report saved to {report_file}")
        except Exception as e:
            logger.error(f"Failed to save report: {e}")
        
        return {
            'visited': len(self.visited_urls),
            'discovered': len(self.discovered_urls),
            'js_files': self.js_analyzer.stats['total_files'],
            'secrets': self.js_analyzer.stats['secrets_found']
        }

    def _process_url(self, url: str, depth: int):
        """Process a single URL"""
        if url in self.visited_urls:
            return
        
        self.visited_urls.add(url)
        logger.info(f"🔍 Processing ({depth}): {url}")
        
        try:
            # Check if it's a JS file FIRST
            if url.endswith('.js') or '.js?' in url or url.endswith('.js.map'):
                logger.info(f"📜 Processing JS file: {url}")
                self._process_js_file(url)
                return
            
            # Fetch the page
            response = self.session.get(url, timeout=30, allow_redirects=True, verify=False)
            
            if response.status_code != 200:
                logger.debug(f"Non-200 response: {response.status_code} - {url}")
                return
            
            # Check content type for JavaScript
            content_type = response.headers.get('content-type', '').lower()
            if 'javascript' in content_type or 'application/json' in content_type:
                logger.info(f"📜 Content-Type is JS/JSON: {url}")
                self._process_js_content(url, response.text)
                return
            
            # Store URL
            self.storage.add_url(url, 'GET', {
                'status_code': response.status_code,
                'content_type': content_type,
                'content_length': len(response.content)
            })
            
            # Parse HTML
            soup = BeautifulSoup(response.text, 'lxml')
            
            # Extract ALL JavaScript files from HTML
            self._extract_js_files(soup, url)
            
            # Extract forms
            self._process_forms(soup, url)
            
            # Extract all links
            self._process_links(soup, url, depth)
            
            # Extract API endpoints from HTML
            self._process_api_endpoints(soup, url)
            
            # Check for inline JavaScript
            self._process_inline_js(response.text, url)
            
        except requests.RequestException as e:
            logger.debug(f"Request error for {url}: {e}")
        except Exception as e:
            logger.error(f"Error processing {url}: {e}")

    def _extract_js_files(self, soup: BeautifulSoup, base_url: str):
        """Extract all JavaScript files from HTML"""
        js_sources = []
        
        # Find all script tags with src attribute
        for script in soup.find_all('script'):
            src = script.get('src')
            if src:
                # Convert to absolute URL
                absolute_url = urljoin(base_url, src)
                js_sources.append(absolute_url)
        
        # Also check for JavaScript in link tags with rel="preload" or "modulepreload"
        for link in soup.find_all('link', {'rel': ['preload', 'modulepreload', 'prefetch']}):
            href = link.get('href')
            if href and '.js' in href:
                absolute_url = urljoin(base_url, href)
                js_sources.append(absolute_url)
        
        # Also check for JavaScript in script tags with type="module"
        for script in soup.find_all('script', {'type': ['module', 'text/javascript']}):
            src = script.get('src')
            if src:
                absolute_url = urljoin(base_url, src)
                js_sources.append(absolute_url)
        
        # Process each JS file
        for js_url in js_sources:
            if js_url not in self.js_files_found:
                self.js_files_found.add(js_url)
                logger.info(f"📜 Found JS file: {js_url}")
                # Process it immediately
                self._process_js_file(js_url)

    def _process_js_file(self, url: str):
        """Process a JavaScript file"""
        try:
            # Fetch the JS content
            response = self.session.get(url, timeout=30, verify=False)
            if response.status_code == 200:
                content = response.text
                logger.info(f"✅ Downloaded JS file: {url} ({len(content)} bytes)")
                
                # Analyze the JS
                analysis = self.js_analyzer.analyze_url(url, self.session)
                
                # Extract API endpoints from JS analysis
                if analysis.get('apis'):
                    for api_url in analysis['apis']:
                        self.storage.add_api_endpoint(api_url, 'GET', {})
                        self.discovered_urls.add(api_url)
                        logger.info(f"🔗 Found API endpoint in JS: {api_url}")
                
                # Store the JS file
                self.storage.add_js_file(url, content[:500], analysis)
                
                # Extract any URLs from the JS content
                self._extract_urls_from_js(content, url)
            else:
                logger.warning(f"Failed to download JS: {url} (Status: {response.status_code})")
        except Exception as e:
            logger.error(f"Error processing JS {url}: {e}")

    def _process_js_content(self, url: str, content: str):
        """Process JavaScript content directly"""
        try:
            logger.info(f"📜 Processing JS content: {url}")
            analysis = self.js_analyzer._analyze_content(content, url)
            
            if analysis.get('apis'):
                for api_url in analysis['apis']:
                    self.storage.add_api_endpoint(api_url, 'GET', {})
                    self.discovered_urls.add(api_url)
            
            self.storage.add_js_file(url, content[:500], analysis)
            self._extract_urls_from_js(content, url)
        except Exception as e:
            logger.error(f"Error processing JS content: {e}")

    def _extract_urls_from_js(self, content: str, base_url: str):
        """Extract URLs from JavaScript content"""
        # Look for URL patterns in JS
        url_pattern = r'https?://[^\s"\'<>]+'
        matches = re.findall(url_pattern, content)
        
        for url in matches:
            # Filter out common false positives
            if not any(ext in url for ext in ['.js', '.css', '.png', '.jpg', '.gif', '.svg', '.ico']):
                if url not in self.discovered_urls:
                    self.discovered_urls.add(url)
                    self.queue.append((url, 0))
                    logger.debug(f"Found URL in JS: {url}")

    def _process_forms(self, soup: BeautifulSoup, base_url: str):
        """Process forms found in HTML"""
        forms = soup.find_all('form')
        
        for form in forms:
            form_data = {
                'action': urljoin(base_url, form.get('action', '')),
                'method': form.get('method', 'GET').upper(),
                'fields': []
            }
            
            # Extract input fields
            for input_tag in form.find_all(['input', 'textarea', 'select']):
                field_type = input_tag.get('type', 'text')
                field_name = input_tag.get('name', '')
                
                if field_name:  # Only include named fields
                    field_data = {
                        'name': field_name,
                        'type': field_type,
                        'required': input_tag.get('required') is not None,
                        'value': input_tag.get('value', '')
                    }
                    
                    # Check for specific input types
                    if field_type in ['password', 'email', 'tel', 'number']:
                        field_data['sensitive'] = True
                    
                    form_data['fields'].append(field_data)
            
            # Store form if it has fields
            if form_data['fields']:
                self.storage.add_form(form_data)
                
                # Add form action to URLs
                if form_data['action'] and form_data['action'] not in self.visited_urls:
                    self.discovered_urls.add(form_data['action'])
                    
                    # Also add to queue for deeper crawling
                    if form_data['action'].startswith('http'):
                        self.queue.append((form_data['action'], 0))

    def _process_links(self, soup: BeautifulSoup, base_url: str, current_depth: int):
        """Process all links found in HTML"""
        if current_depth >= self.max_depth:
            return
        
        # Get all links
        for link in soup.find_all(['a', 'link']):
            href = link.get('href')
            if not href:
                continue
            
            # Convert to absolute URL
            absolute_url = urljoin(base_url, href)
            
            # Skip if already discovered or ignored
            if absolute_url in self.discovered_urls:
                continue
            if self._should_ignore(absolute_url):
                continue
            
            # Add to discovered set
            self.discovered_urls.add(absolute_url)
            
            # Add to queue for processing
            self.queue.append((absolute_url, current_depth + 1))
            
            # Store endpoint
            self.storage.add_url(absolute_url, 'GET', {'discovered_from': base_url})

    def _process_api_endpoints(self, soup: BeautifulSoup, base_url: str):
        """Process API endpoints found in HTML"""
        api_patterns = [
            r'/api/',
            r'/rest/',
            r'/v\d+/',
            r'/graphql',
            r'/swagger',
            r'/docs',
            r'/json',
            r'/data'
        ]
        
        # Search in script tags and text
        for script in soup.find_all('script'):
            if script.string:
                text = script.string
                for pattern in api_patterns:
                    if pattern in text:
                        # Extract potential API URLs
                        urls = re.findall(r'["\']([^"\']*' + pattern.replace('/', '\\/') + r'[^"\']*)["\']', text)
                        for url in urls:
                            if url and not url.startswith('//'):
                                absolute_url = urljoin(base_url, url)
                                self.storage.add_api_endpoint(absolute_url, 'GET', {})
                                self.discovered_urls.add(absolute_url)

    def _process_inline_js(self, html: str, base_url: str):
        """Process inline JavaScript for secrets and endpoints"""
        # Extract script tags with JavaScript
        script_pattern = r'<script[^>]*>([\s\S]*?)<\/script>'
        scripts = re.findall(script_pattern, html)
        
        for script in scripts:
            if script.strip():
                # Check if it's not an external script (no src)
                if 'src=' not in script[:200]:  # Simple check
                    # Analyze inline JS
                    analysis = self.js_analyzer._analyze_content(script, base_url)
                    
                    # Store any findings
                    if analysis.get('secrets'):
                        for secret in analysis['secrets']:
                            self.storage.add_secret_finding(
                                base_url,
                                secret['type'],
                                secret['value'],
                                secret.get('line', 0)
                            )

    def _should_ignore(self, url: str) -> bool:
        """Check if URL should be ignored"""
        # Check file extensions
        for ext in self.ignore_extensions:
            if url.lower().endswith(ext):
                return True
        
        # Check for common patterns
        ignore_patterns = [
            '/logout',
            '/signout',
            '/exit',
            '.ico',
            '.svg',
            '/cdn-cgi/',
            '/wp-json/',
            'data:',
            'javascript:',
            'mailto:',
            'tel:'
        ]
        
        for pattern in ignore_patterns:
            if pattern in url.lower():
                return True
        
        return False