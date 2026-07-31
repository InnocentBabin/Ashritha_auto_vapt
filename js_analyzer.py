import re
import json
import requests
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse, urljoin
import logging
import jsbeautifier
from pathlib import Path
from collections import defaultdict
import warnings
from requests.packages.urllib3.exceptions import InsecureRequestWarning

# Suppress SSL warnings
warnings.filterwarnings('ignore', message='Unverified HTTPS request')
warnings.filterwarnings('ignore', category=InsecureRequestWarning)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class JSAnalyzer:
    """Analyzes JavaScript files for secrets, API endpoints, and sensitive data"""
    
    def __init__(self, config: Dict, storage):
        self.config = config
        self.storage = storage
        self.js_config = config.get('js_analysis', {})
        self.secret_patterns = self.js_config.get('secrets_patterns', {})
        
        # Track processed files to avoid duplicates
        self.processed_files: Set[str] = set()
        
        # Expanded false positive patterns (more aggressive filtering)
        self.false_positive_patterns = [
            # Google Analytics
            r'UA-\d+-\d+',
            r'GTM-\w+',
            r'G-\w+',
            r'INVALID_GA4_',
            r'GA4_',
            r'GA_ADS_',
            r'google_tag_manager',
            r'gtag\s*\(\s*["\']',
            r'dataLayer',
            r'ga\(\s*["\']',
            r'google_analytics',
            r'analytics\.js',
            
            # Common SDKs and tracking
            r'facebook.*appid',
            r'fbq\s*\(',
            r'twitter.*analytics',
            r'linkedin.*analytics',
            r'pinterest.*analytics',
            r'snapchat.*analytics',
            r'tiktok.*analytics',
            r'hotjar',
            r'clarity',
            r'mixpanel',
            r'segment',
            r'fullstory',
            r'sentry',
            r'logrocket',
            r'rollbar',
            r'newrelic',
            r'datadog',
            r'amplitude',
            r'optimizely',
            r'vwo',
            r'crazyegg',
            r'mouseflow',
            r'smartlook',
            
            # Development/debug
            r'debug',
            r'console\.log',
            r'console\.debug',
            r'console\.error',
            r'test_',
            r'demo_',
            r'example_',
            r'placeholder',
            r'sample_',
            r'dummy_',
            r'fake_',
            r'mock_',
            r'stub_',
            
            # Common false positive values
            r'INVALID_',
            r'UNKNOWN_',
            r'UNDEFINED',
            r'DISABLED',
            r'ENABLED',
            r'PENDING',
            r'COMPLETED',
            r'CANCELLED',
            r'FAILED',
            r'SUCCESS',
            r'ERROR_',
            r'WARNING_',
            r'INFO_',
            r'DEBUG_',
            r'TRACE_',
            
            # Common variable names
            r'^API_KEY$',
            r'^SECRET$',
            r'^TOKEN$',
            r'^AUTH$',
            r'^PASSWORD$',
            r'^USERNAME$',
            r'^EMAIL$',
            r'^PHONE$',
            r'^ADDRESS$',
            r'^NAME$',
            
            # Environment variable references
            r'\$\{.*?\}',
            r'process\.env\..*',
            r'window\.env\..*',
            r'import\.meta\.env\..*',
            
            # WordPress/Joomla/Drupal specific
            r'wp_',
            r'joomla_',
            r'drupal_',
            r'wordpress',
            r'elementor',
            r'woocommerce',
            r'yoast',
            r'akismet',
            r'jetpack',
            
            # CDN and third-party URLs
            r'cdn\.',
            r'cloudflare',
            r'googleapis',
            r'gstatic',
            r'facebook\.com',
            r'twitter\.com',
            r'linkedin\.com',
            r'instagram\.com',
            r'youtube\.com',
            r'vimeo\.com',
            
            # Version strings
            r'v\d+\.\d+\.\d+',
            r'version_\d+',
            r'ver=\d+\.\d+\.\d+',
            r'?ver=',
            
            # Numbers and IDs
            r'^\d+$',
            r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$',  # UUID
            r'^[0-9a-f]{32}$',  # MD5
            r'^[A-Za-z0-9+/]{4,}={0,2}$',  # Base64 (too short)
        ]
        
        # Safe file patterns (skip these entirely)
        self.safe_file_patterns = [
            'google-analytics',
            'googletagmanager',
            'gtag',
            'facebook',
            'twitter',
            'linkedin',
            'pinterest',
            'instagram',
            'tiktok',
            'snapchat',
            'hotjar',
            'clarity',
            'mixpanel',
            'segment',
            'fullstory',
            'sentry',
            'logrocket',
            'rollbar',
            'newrelic',
            'datadog',
            'amplitude',
            'optimizely',
            'vwo',
            'crazyegg',
            'mouseflow',
            'smartlook',
            'googleads',
            'doubleclick',
            'wp-content/plugins/',
            'wp-content/themes/',
            'wp-includes/',
            'elementor',
            'woocommerce',
            'yoast',
            'akismet',
            'jetpack',
            'cdn.',
            'cloudflare',
            'googleapis',
            'gstatic',
            'bootstrap',
            'jquery',
            'lodash',
            'moment',
            'underscore',
            'backbone',
            'react',
            'vue',
            'angular',
            'svelte',
            'webpack',
            'babel',
            'polyfill',
        ]
        
        # Statistics
        self.stats = {
            'total_files': 0,
            'total_lines': 0,
            'secrets_found': 0,
            'apis_detected': 0,
            'false_positives_skipped': 0,
            'safe_files_skipped': 0
        }
        
        # Store findings per file
        self.file_findings = defaultdict(lambda: {
            'secrets': [],
            'apis': [],
            'urls': [],
            'cloud_services': [],
            'interesting_patterns': []
        })

    def is_safe_file(self, url: str) -> bool:
        """Check if the file is a known safe/third-party file"""
        url_lower = url.lower()
        
        # Skip if it matches any safe pattern
        for pattern in self.safe_file_patterns:
            if pattern in url_lower:
                return True
        
        # Skip if it's from WordPress plugins (usually third-party)
        if '/plugins/' in url_lower or '/themes/' in url_lower:
            return True
        
        # Skip if it's a minified file (hard to analyze, high false positive rate)
        if '.min.js' in url_lower:
            return True
        
        return False

    def is_false_positive(self, value: str, pattern_type: str = None, context: str = "") -> bool:
        """Check if a potential secret is actually a false positive"""
        if not value:
            return True
            
        value_str = str(value).strip()
        
        # Skip very short values (minimum 8 chars for API keys, 4 for others)
        min_length = 8 if pattern_type == 'api_key' else 4
        if len(value_str) < min_length:
            return True
        
        # Skip values that are all numbers
        if value_str.replace('.', '').replace('-', '').replace('_', '').isdigit():
            return True
        
        # Check if the value appears in a safe context
        if context:
            safe_context = ['console.log', 'debugger', 'test', 'demo', 'example', 'placeholder']
            if any(ctx in context.lower() for ctx in safe_context):
                return True
        
        # Check against false positive patterns
        for pattern in self.false_positive_patterns:
            if re.search(pattern, value_str, re.IGNORECASE):
                return True
        
        # Skip values that are common variable names
        common_vars = [
            'api_key', 'secret', 'token', 'auth', 'password', 'username', 'email',
            'phone', 'address', 'name', 'id', 'key', 'hash', 'salt', 'iv'
        ]
        if value_str.lower() in common_vars:
            return True
        
        # Skip values that are just paths
        if re.match(r'^/[a-zA-Z0-9/_-]+$', value_str):
            return True
        
        # Skip values that are just HTML/CSS classes
        if re.match(r'^[a-zA-Z-]+$', value_str) and len(value_str) < 20:
            return True
        
        # Skip values that contain spaces (unless they're very long)
        if ' ' in value_str and len(value_str) < 20:
            return True
        
        # Validate specific types
        if pattern_type == 'api_key':
            if not self._validate_api_key(value_str):
                return True
        elif pattern_type == 'credentials':
            if not self._validate_credentials(value_str):
                return True
        elif pattern_type == 'cloud_services':
            if not self._validate_cloud_service(value_str):
                return True
        
        return False

    def _validate_api_key(self, value: str) -> bool:
        """Validate if a potential API key is legitimate"""
        # Must be at least 16 characters
        if len(value) < 16:
            return False
        
        # Must contain a mix of characters
        has_upper = any(c.isupper() for c in value)
        has_lower = any(c.islower() for c in value)
        has_digit = any(c.isdigit() for c in value)
        
        # At least 2 of 3 character types
        if not (has_upper + has_lower + has_digit >= 2):
            return False
        
        # Check for specific patterns
        if re.match(r'^[A-Z0-9]{20,}$', value):  # All uppercase alphanumeric - could be valid
            return True
        if re.match(r'^[a-zA-Z0-9-_]{30,}$', value):  # Base64-like - could be valid
            return True
        
        # Skip if it looks like a UUID
        if re.match(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', value, re.IGNORECASE):
            return False
        
        # Skip common false positive patterns
        false_patterns = [
            r'^[A-Za-z0-9]+_test$',
            r'^[A-Za-z0-9]+_demo$',
            r'^[A-Za-z0-9]+_example$',
            r'^placeholder$',
            r'^your_[a-z_]+$',
            r'^<your_[a-z_]+>$',
        ]
        for pattern in false_patterns:
            if re.match(pattern, value, re.IGNORECASE):
                return False
        
        return True

    def _validate_credentials(self, value: str) -> bool:
        """Validate if a potential credential is legitimate"""
        # Must be at least 8 characters
        if len(value) < 8:
            return False
        
        # Skip if it looks like a placeholder
        if '<' in value or '>' in value or 'your_' in value.lower():
            return False
        
        # Skip if it looks like an environment variable reference
        if re.match(r'\${\s*[A-Z_]+\s*}', value):
            return False
        
        # Skip if it's just a common word
        common_words = ['password', 'secret', 'token', 'auth', 'admin', 'user', 'test']
        if value.lower() in common_words:
            return False
        
        return True

    def _validate_cloud_service(self, value: str) -> bool:
        """Validate if a potential cloud service key is legitimate"""
        # Must be at least 10 characters
        if len(value) < 10:
            return False
        
        # Check for specific patterns
        if value.startswith('AC'):  # Twilio
            return len(value) > 20
        if value.startswith('AKIA'):  # AWS
            return len(value) > 15
        if value.startswith(('sk_', 'pk_')):  # Stripe
            return len(value) > 20
        if value.startswith('SG.'):  # Sendgrid
            return len(value) > 20
        
        return True

    def analyze_url(self, url: str, session) -> Dict:
        """Analyze a JavaScript file from a URL"""
        try:
            # Skip if already processed
            if url in self.processed_files:
                logger.debug(f"Already processed: {url}")
                return {}
            
            # Check if it's a safe file
            if self.is_safe_file(url):
                logger.info(f"⏭️ Skipping safe file: {url}")
                self.stats['safe_files_skipped'] += 1
                return {}
            
            logger.info(f"📜 Analyzing JS file: {url}")
            
            # Fetch JS content
            try:
                response = session.get(url, timeout=30, verify=False)
            except Exception as e:
                logger.warning(f"Failed to fetch JS: {url} - {e}")
                return {}
            
            if response.status_code != 200:
                logger.warning(f"Failed to fetch JS: {url} (Status: {response.status_code})")
                return {}
            
            content = response.text
            self.stats['total_files'] += 1
            self.processed_files.add(url)
            
            # Format content for better analysis
            try:
                beautified = jsbeautifier.beautify(content)
            except:
                beautified = content
            
            # Analyze the content
            analysis = self._analyze_content(beautified, url)
            
            # Only store if there are actual findings
            if analysis.get('secrets') or analysis.get('apis') or analysis.get('cloud_services'):
                # Store results aggregated by file
                self.file_findings[url] = {
                    'secrets': analysis.get('secrets', []),
                    'apis': analysis.get('apis', []),
                    'urls': analysis.get('urls', []),
                    'cloud_services': analysis.get('cloud_services', [])
                }
                
                # Store in storage
                self.storage.add_js_file(url, content[:500], analysis)
                
                # Log findings
                if analysis.get('secrets'):
                    logger.warning(f"🔐 Found {len(analysis['secrets'])} potential secrets in {url}")
                if analysis.get('apis'):
                    logger.info(f"🔗 Found {len(analysis['apis'])} API endpoints in {url}")
            else:
                logger.debug(f"No findings in {url}")
            
            return analysis
            
        except Exception as e:
            logger.error(f"Error analyzing JS {url}: {e}")
            return {}

    def _analyze_content(self, content: str, url: str) -> Dict:
        """Analyze JavaScript content for various patterns"""
        analysis = {
            'secrets': [],
            'apis': [],
            'urls': [],
            'suspicious_patterns': [],
            'cloud_services': []
        }
        
        # Track found secrets to avoid duplicates
        found_secrets = set()
        
        # Analyze line by line for better context
        lines = content.split('\n')
        self.stats['total_lines'] += len(lines)
        
        for line_num, line in enumerate(lines, 1):
            # Skip empty lines and comments
            if not line.strip():
                continue
            if line.strip().startswith('//') or line.strip().startswith('/*'):
                continue
            
            # Check for secrets with context
            secrets = self._find_secrets(line, line_num, url)
            for secret in secrets:
                secret_key = f"{secret['type']}_{secret['value']}"
                if secret_key not in found_secrets:
                    found_secrets.add(secret_key)
                    # Only add if not a false positive
                    if not self.is_false_positive(secret['value'], secret['type'], line):
                        analysis['secrets'].append(secret)
                        self.stats['secrets_found'] += 1
            
            # Check for API endpoints
            apis = self._find_api_endpoints(line, url)
            if apis:
                analysis['apis'].extend(apis)
                self.stats['apis_detected'] += len(apis)
            
            # Check for cloud services
            cloud_services = self._find_cloud_services(line)
            if cloud_services:
                analysis['cloud_services'].extend(cloud_services)
            
            # Check for hardcoded URLs
            urls = self._find_urls(line)
            if urls:
                analysis['urls'].extend(urls)
        
        # Remove duplicates
        analysis['secrets'] = self._deduplicate_secrets(analysis['secrets'])
        analysis['apis'] = list(set(analysis['apis']))
        analysis['urls'] = list(set(analysis['urls']))
        analysis['cloud_services'] = self._deduplicate_cloud_services(analysis['cloud_services'])
        
        return analysis

    def _find_secrets(self, line: str, line_num: int, file_url: str) -> List[Dict]:
        """Find secrets in a line of JavaScript"""
        secrets = []
        
        # Skip lines that are clearly false positives
        if self._line_is_false_positive(line):
            return secrets
        
        for secret_type, patterns in self.secret_patterns.items():
            for pattern in patterns:
                try:
                    matches = re.findall(pattern, line, re.IGNORECASE)
                    for match in matches:
                        # Handle tuple matches (groups)
                        if isinstance(match, tuple):
                            # Get the most likely value (the last non-empty group)
                            for m in reversed(match):
                                if m and len(str(m)) > 5:
                                    match = m
                                    break
                            else:
                                match = match[0] if match else None
                        
                        if not match:
                            continue
                        
                        match_str = str(match).strip()
                        
                        # Skip if it's a false positive
                        if self.is_false_positive(match_str, secret_type, line):
                            continue
                        
                        secret_data = {
                            'type': secret_type,
                            'value': match_str[:100],  # Truncate for safety
                            'line': line_num,
                            'file': file_url
                        }
                        secrets.append(secret_data)
                        
                except re.error as e:
                    continue
        
        return secrets

    def _line_is_false_positive(self, line: str) -> bool:
        """Check if a line is likely a false positive"""
        # Skip lines that are comments
        if line.strip().startswith('//') or line.strip().startswith('/*'):
            return True
        
        # Skip lines with common false positive indicators
        false_indicators = [
            'console.log',
            'console.debug',
            'console.error',
            'debugger',
            'test(',
            'example(',
            'demo(',
            'TODO:',
            'FIXME:',
            'NOTE:',
            '//',
            '/*',
            '* ',
        ]
        for indicator in false_indicators:
            if indicator in line:
                return True
        
        return False

    def _find_api_endpoints(self, line: str, base_url: str) -> List[str]:
        """Find API endpoints in JavaScript code"""
        apis = []
        
        # Skip lines that are comments
        if line.strip().startswith('//') or line.strip().startswith('/*'):
            return apis
        
        # Common API patterns with stricter matching
        patterns = [
            r'(?:url|endpoint|uri|path)\s*[:=]\s*["\']([^"\']+)["\']',
            r'fetch\s*\(\s*["\']([^"\']+)["\']',
            r'axios\s*\.\s*(?:get|post|put|delete|patch)\s*\(\s*["\']([^"\']+)["\']',
            r'\$\s*\.\s*(?:ajax|get|post)\s*\(\s*["\']([^"\']+)["\']',
            r'api\s*\.\s*(?:get|post|put|delete|patch)\s*\(\s*["\']([^"\']+)["\']',
            r'fetch\(\s*`([^`]+)`',
        ]
        
        for pattern in patterns:
            try:
                matches = re.findall(pattern, line, re.IGNORECASE)
                for match in matches:
                    if isinstance(match, tuple):
                        match = match[0]
                    
                    if not match or len(match) < 3:
                        continue
                    
                    # Skip common false positives
                    if match.startswith('//') or match.startswith('#'):
                        continue
                    
                    # Skip if it contains common false positive patterns
                    false_patterns = ['wp-content', 'wp-includes', 'elementor', 'jquery', 'bootstrap']
                    if any(p in match.lower() for p in false_patterns):
                        continue
                    
                    # Handle template literals (simplified)
                    if '${' in match:
                        # Only include if it has a clear path structure
                        if not self._is_valid_api_path(match):
                            continue
                    
                    # Convert relative to absolute URL
                    if match.startswith('/'):
                        parsed_base = urlparse(base_url)
                        match = f"{parsed_base.scheme}://{parsed_base.netloc}{match}"
                    elif not match.startswith('http'):
                        # It might be a relative path
                        if match.startswith('./') or match.startswith('../'):
                            match = urljoin(base_url, match)
                        else:
                            # Skip if it doesn't look like a URL
                            if not self._is_valid_api_path(match):
                                continue
                    
                    # Check if it's a valid API endpoint
                    if self._is_valid_api_endpoint(match):
                        apis.append(match)
            except re.error:
                continue
        
        return apis

    def _is_valid_api_path(self, path: str) -> bool:
        """Check if a path looks like a valid API endpoint"""
        if not path or len(path) < 3:
            return False
        
        # Check for API indicators
        api_indicators = ['api', 'rest', 'v1', 'v2', 'v3', 'graphql', 'json', 'data', 'webhook']
        if any(indicator in path.lower() for indicator in api_indicators):
            return True
        
        # Check for path structure
        if path.startswith('/') and '/' in path[1:]:
            return True
        
        return False

    def _is_valid_api_endpoint(self, url: str) -> bool:
        """Check if a URL is a valid API endpoint"""
        # Must have a path
        parsed = urlparse(url)
        if not parsed.path or parsed.path == '/':
            return False
        
        # Must have API indicators
        api_indicators = ['api', 'rest', 'v1', 'v2', 'v3', 'graphql', 'json', 'webhook']
        if not any(indicator in url.lower() for indicator in api_indicators):
            return False
        
        # Skip common false positives
        false_patterns = ['wp-content', 'wp-includes', 'elementor', '.js', '.css', '.png']
        if any(p in url.lower() for p in false_patterns):
            return False
        
        return True

    def _find_urls(self, line: str) -> List[str]:
        """Find all URLs in a line of JavaScript"""
        urls = []
        
        # Skip lines that are comments
        if line.strip().startswith('//') or line.strip().startswith('/*'):
            return urls
        
        # URL pattern with stricter matching
        url_pattern = r'https?://[^\s"\'<>]+'
        matches = re.findall(url_pattern, line)
        
        for match in matches:
            # Filter out common false positives
            false_extensions = ['.js', '.css', '.png', '.jpg', '.gif', '.svg', '.ico', '.woff', '.ttf', '.eot']
            if any(ext in match.lower() for ext in false_extensions):
                continue
            
            # Filter out CDN and common third-party URLs
            if 'cdn.' in match.lower():
                continue
            if 'googleapis' in match.lower():
                continue
            if 'gstatic' in match.lower():
                continue
            if 'cloudflare' in match.lower():
                continue
            if 'facebook.com' in match.lower():
                continue
            if 'twitter.com' in match.lower():
                continue
            if 'linkedin.com' in match.lower():
                continue
            
            # Filter out WordPress URLs
            if 'wp-content' in match.lower() or 'wp-includes' in match.lower():
                continue
            
            urls.append(match)
        
        return urls

    def _find_cloud_services(self, line: str) -> List[Dict]:
        """Detect cloud service configurations and credentials"""
        services = []
        
        # Skip lines that are comments
        if line.strip().startswith('//') or line.strip().startswith('/*'):
            return services
        
        cloud_patterns = {
            'twilio': r'(?:accountSid|authToken|TWILIO_[A-Z_]+)\s*[=:]\s*["\']([^"\']+)["\']',
            'aws': r'(?:AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|AKIA[0-9A-Z]{16})\s*[=:]\s*["\']([^"\']+)["\']',
            'azure': r'(?:AZURE_[A-Z_]+_KEY|azure\.[a-z]+Key)\s*[=:]\s*["\']([^"\']+)["\']',
            'gcp': r'(?:GCP_[A-Z_]+_KEY|google\.cloud\.[a-z]+Key)\s*[=:]\s*["\']([^"\']+)["\']',
            'openai': r'(?:openai|OPENAI_API_KEY)\s*[=:]\s*["\']([^"\']+)["\']',
            'sendgrid': r'(?:SENDGRID_API_KEY)\s*[=:]\s*["\']([^"\']+)["\']',
            'stripe': r'(?:STRIPE_[A-Z_]+_KEY|stripe\.(?:publishable|secret)Key)\s*[=:]\s*["\']([^"\']+)["\']',
            'github': r'(?:GITHUB_[A-Z_]+|github\.token)\s*[=:]\s*["\']([^"\']+)["\']',
        }
        
        for service, pattern in cloud_patterns.items():
            try:
                matches = re.findall(pattern, line, re.IGNORECASE)
                for match in matches:
                    if isinstance(match, tuple):
                        match = match[0]
                    
                    if not match or len(match) < 5:
                        continue
                    
                    # Skip false positives
                    if self.is_false_positive(match, service, line):
                        continue
                    
                    # Additional validation
                    if service == 'twilio':
                        if not match.startswith('AC') and not len(match) > 20:
                            continue
                    elif service == 'aws':
                        if not match.startswith('AKIA') and not len(match) > 15:
                            continue
                    elif service == 'stripe':
                        if not match.startswith(('sk_', 'pk_')) and not len(match) > 20:
                            continue
                    
                    services.append({
                        'service': service,
                        'key': match[:50],
                        'confidence': 'high' if 'KEY' in match.upper() else 'medium'
                    })
            except re.error:
                continue
        
        return services

    def _deduplicate_secrets(self, secrets: List[Dict]) -> List[Dict]:
        """Remove duplicate secrets"""
        seen = set()
        unique_secrets = []
        
        for secret in secrets:
            key = f"{secret.get('type', 'unknown')}_{secret.get('value', '')}"
            if key not in seen:
                seen.add(key)
                unique_secrets.append(secret)
        
        return unique_secrets

    def _deduplicate_cloud_services(self, services: List[Dict]) -> List[Dict]:
        """Remove duplicate cloud service detections"""
        seen = set()
        unique_services = []
        
        for service in services:
            key = f"{service.get('service', 'unknown')}_{service.get('key', '')}"
            if key not in seen:
                seen.add(key)
                unique_services.append(service)
        
        return unique_services

    def get_file_summary(self, url: str) -> Dict:
        """Get summarized findings for a specific file"""
        findings = self.file_findings.get(url, {})
        
        return {
            'url': url,
            'total_secrets': len(findings.get('secrets', [])),
            'total_apis': len(findings.get('apis', [])),
            'total_urls': len(findings.get('urls', [])),
            'total_cloud_services': len(findings.get('cloud_services', [])),
            'secrets': findings.get('secrets', [])[:10],
            'apis': findings.get('apis', [])[:10],
            'cloud_services': findings.get('cloud_services', [])[:5]
        }

    def get_all_findings(self) -> Dict:
        """Get all findings aggregated by file"""
        return {
            'total_files_analyzed': len(self.file_findings),
            'total_secrets_found': self.stats['secrets_found'],
            'false_positives_skipped': self.stats['false_positives_skipped'],
            'safe_files_skipped': self.stats['safe_files_skipped'],
            'files': {
                url: self.get_file_summary(url) 
                for url in self.file_findings.keys()
            }
        }

    def print_summary(self):
        """Print a summary of all findings"""
        print("\n" + "=" * 60)
        print("JAVASCRIPT ANALYSIS SUMMARY")
        print("=" * 60)
        print(f"📊 Files Analyzed:         {self.stats['total_files']}")
        print(f"🔐 Potential Secrets Found: {self.stats['secrets_found']}")
        print(f"🔄 API Endpoints Found:    {self.stats['apis_detected']}")
        print(f"⏭️ False Positives Skipped: {self.stats['false_positives_skipped']}")
        print(f"🔒 Safe Files Skipped:     {self.stats['safe_files_skipped']}")
        print("=" * 60)
        
        # Show findings per file
        if self.file_findings:
            print("\n📜 FINDINGS PER FILE:")
            for url, findings in self.file_findings.items():
                secrets_count = len(findings.get('secrets', []))
                apis_count = len(findings.get('apis', []))
                cloud_count = len(findings.get('cloud_services', []))
                
                if secrets_count > 0 or apis_count > 0 or cloud_count > 0:
                    print(f"\n  📄 {url}")
                    if secrets_count > 0:
                        print(f"    🔐 {secrets_count} potential secrets found:")
                        for secret in findings.get('secrets', [])[:3]:
                            print(f"      - {secret.get('type', 'Unknown')}: {secret.get('value', 'N/A')[:50]}...")
                        if secrets_count > 3:
                            print(f"      - ... and {secrets_count - 3} more")
                    if apis_count > 0:
                        print(f"    🔄 {apis_count} API endpoints found")
                        for api in findings.get('apis', [])[:3]:
                            print(f"      - {api}")
                    if cloud_count > 0:
                        print(f"    ☁️  {cloud_count} cloud services detected")
                        for cloud in findings.get('cloud_services', [])[:3]:
                            print(f"      - {cloud.get('service', 'Unknown')}: {cloud.get('key', 'N/A')[:30]}...")
        
        print("\n" + "=" * 60)