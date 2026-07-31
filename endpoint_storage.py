import json
import os
import re
from datetime import datetime
from typing import Dict, List, Any, Optional
import logging
from pathlib import Path
from urllib.parse import urlparse

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class EndpointStorage:
    """Handles storage and retrieval of discovered endpoints and analysis results"""
    
    def __init__(self, config: Dict, target_url: str = None):
        self.config = config
        self.storage_config = config.get('storage', {})
        self.target_url = target_url
        
        # Generate target folder name
        self.target_folder = self._generate_target_folder(target_url) if target_url else 'default'
        
        # Create output directories for this target
        self._create_target_directories()
        
        # In-memory storage
        self.endpoints = {
            'urls': [],
            'forms': [],
            'js_files': [],
            'api_endpoints': [],
            'static_files': [],
            'params': {}
        }
        
        self.js_analysis = {
            'files': [],
            'secrets_found': [],
            'apis_detected': [],
            'suspicious_patterns': []
        }
        
        # Load existing data if available
        self._load_existing_data()

    def _generate_target_folder(self, target_url: str) -> str:
        """Generate a safe folder name from the target URL"""
        try:
            parsed = urlparse(target_url)
            # Get domain without www and replace dots with underscores
            domain = parsed.netloc or parsed.path
            # Remove www. if present
            domain = re.sub(r'^www\.', '', domain)
            # Replace special characters with underscores
            folder_name = re.sub(r'[^a-zA-Z0-9]', '_', domain)
            # Remove trailing underscores
            folder_name = folder_name.strip('_')
            return folder_name
        except:
            # Fallback to a hash of the URL
            import hashlib
            return hashlib.md5(target_url.encode()).hexdigest()[:10]

    def _create_target_directories(self):
        """Create target-specific output directories"""
        # Base directories for this target
        self.target_base_dir = os.path.join('output', self.target_folder)
        
        self.target_dirs = {
            'endpoints': os.path.join(self.target_base_dir, 'endpoints'),
            'js_analysis': os.path.join(self.target_base_dir, 'js_analysis'),
            'reports': os.path.join(self.target_base_dir, 'reports'),
            'screenshots': os.path.join(self.target_base_dir, 'screenshots'),
            'attacks': os.path.join(self.target_base_dir, 'attacks')
        }
        
        # Create all directories
        for dir_path in self.target_dirs.values():
            Path(dir_path).mkdir(parents=True, exist_ok=True)
        
        logger.info(f"Created target directories for: {self.target_folder}")

    def _load_existing_data(self):
        """Load existing data from target-specific storage files"""
        endpoints_file = self._get_file_path('endpoints_file')
        if endpoints_file and os.path.exists(endpoints_file):
            try:
                with open(endpoints_file, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    self.endpoints = data.get('endpoints', self.endpoints)
                    self.js_analysis = data.get('js_analysis', self.js_analysis)
                logger.info(f"Loaded existing data from {self.target_folder}")
            except Exception as e:
                logger.warning(f"Failed to load existing data: {e}")

    def _get_file_path(self, config_key: str) -> str:
        """Get the target-specific file path for a given config key"""
        base_filename = self.storage_config.get(config_key, '')
        if not base_filename:
            return None
        
        # Extract filename from path
        filename = os.path.basename(base_filename)
        
        # Determine which directory to use
        if 'endpoints' in config_key:
            dir_path = self.target_dirs['endpoints']
        elif 'js_analysis' in config_key:
            dir_path = self.target_dirs['js_analysis']
        elif 'report' in config_key:
            dir_path = self.target_dirs['reports']
        else:
            dir_path = self.target_base_dir
        
        return os.path.join(dir_path, filename)

    def add_url(self, url: str, method: str = 'GET', data: Dict = None):
        """Add a URL endpoint to storage"""
        endpoint_data = {
            'url': url,
            'method': method,
            'timestamp': datetime.now().isoformat(),
            'data': data or {}
        }
        
        # Check if endpoint already exists
        existing = next((e for e in self.endpoints['urls'] if e.get('url') == url), None)
        if not existing:
            self.endpoints['urls'].append(endpoint_data)
            logger.debug(f"Added URL: {url}")
        else:
            # Update existing endpoint data
            existing.update(endpoint_data)

    def add_form(self, form_data: Dict):
        """Add a discovered form to storage"""
        self.endpoints['forms'].append({
            'form': form_data,
            'timestamp': datetime.now().isoformat()
        })
        logger.debug(f"Added form from: {form_data.get('action', 'unknown')}")

    def add_js_file(self, url: str, content: str = None, analysis: Dict = None):
        """Add a JavaScript file to storage"""
        js_data = {
            'url': url,
            'content_preview': content[:500] if content else None,
            'analysis': analysis or {},
            'timestamp': datetime.now().isoformat()
        }
        
        self.endpoints['js_files'].append(js_data)
        logger.debug(f"Added JS file: {url}")

    def add_api_endpoint(self, url: str, method: str, params: Dict = None):
        """Add an API endpoint to storage"""
        api_data = {
            'url': url,
            'method': method,
            'params': params or {},
            'timestamp': datetime.now().isoformat()
        }
        
        self.endpoints['api_endpoints'].append(api_data)
        logger.debug(f"Added API endpoint: {method} {url}")

    def add_secret_finding(self, file_url: str, secret_type: str, value: str, line: int):
        """Add a discovered secret to storage"""
        finding = {
            'file': file_url,
            'type': secret_type,
            'value': value[:100],  # Truncate for safety
            'line': line,
            'timestamp': datetime.now().isoformat()
        }
        
        self.js_analysis['secrets_found'].append(finding)
        logger.warning(f" Secret found: {secret_type} in {file_url}")

    def save(self):
        """Save all data to target-specific files"""
        try:
            # Save complete data
            complete_file = os.path.join(self.target_base_dir, 'complete_data.json')
            with open(complete_file, 'w', encoding='utf-8') as f:
                json.dump({
                    'target': {
                        'url': self.target_url,
                        'folder': self.target_folder,
                        'scan_time': datetime.now().isoformat()
                    },
                    'endpoints': self.endpoints,
                    'js_analysis': self.js_analysis,
                    'metadata': {
                        'total_urls': len(self.endpoints['urls']),
                        'total_forms': len(self.endpoints['forms']),
                        'total_js': len(self.endpoints['js_files']),
                        'total_apis': len(self.endpoints['api_endpoints']),
                        'total_secrets': len(self.js_analysis['secrets_found']),
                        'timestamp': datetime.now().isoformat()
                    }
                }, f, indent=2, ensure_ascii=False)
            logger.info(f"Complete data saved for {self.target_folder}")
            
            # Save endpoints
            endpoints_file = self._get_file_path('endpoints_file')
            if endpoints_file:
                with open(endpoints_file, 'w', encoding='utf-8') as f:
                    json.dump({
                        'endpoints': self.endpoints,
                        'metadata': {
                            'total_urls': len(self.endpoints['urls']),
                            'total_forms': len(self.endpoints['forms']),
                            'total_js': len(self.endpoints['js_files']),
                            'total_apis': len(self.endpoints['api_endpoints']),
                            'timestamp': datetime.now().isoformat()
                        }
                    }, f, indent=2, ensure_ascii=False)
                logger.info(f"Endpoints saved to {endpoints_file}")
            
            # Save JS analysis
            js_analysis_file = self._get_file_path('js_analysis_file')
            if js_analysis_file:
                with open(js_analysis_file, 'w', encoding='utf-8') as f:
                    json.dump({
                        'analysis': self.js_analysis,
                        'metadata': {
                            'total_secrets': len(self.js_analysis['secrets_found']),
                            'total_files': len(self.js_analysis['files']),
                            'timestamp': datetime.now().isoformat()
                        }
                    }, f, indent=2, ensure_ascii=False)
                logger.info(f"JS analysis saved to {js_analysis_file}")
            
            # Save categorized endpoints
            categorized_file = self._get_file_path('categorized_file')
            if categorized_file:
                with open(categorized_file, 'w', encoding='utf-8') as f:
                    json.dump({
                        'categorized_endpoints': self.categorize_endpoints(),
                        'timestamp': datetime.now().isoformat()
                    }, f, indent=2, ensure_ascii=False)
                logger.info(f"Categorized endpoints saved to {categorized_file}")
            
            # Save forms
            forms_file = self._get_file_path('forms_file')
            if forms_file:
                with open(forms_file, 'w', encoding='utf-8') as f:
                    json.dump({
                        'forms': self.endpoints['forms'],
                        'timestamp': datetime.now().isoformat()
                    }, f, indent=2, ensure_ascii=False)
                logger.info(f"Forms saved to {forms_file}")
            
            # Save attack targets
            attack_file = os.path.join(self.target_dirs['attacks'], 'attack_targets.json')
            with open(attack_file, 'w', encoding='utf-8') as f:
                json.dump({
                    'attack_targets': self.export_for_attacks(),
                    'timestamp': datetime.now().isoformat()
                }, f, indent=2, ensure_ascii=False)
            logger.info(f"Attack targets saved to {attack_file}")
            
            # Save report
            report_file = self._get_file_path('report_file')
            if report_file:
                with open(report_file, 'w', encoding='utf-8') as f:
                    json.dump({
                        'report': self.generate_report_text(),
                        'target': self.target_url,
                        'folder': self.target_folder,
                        'metadata': {
                            'total_urls': len(self.endpoints['urls']),
                            'total_secrets': len(self.js_analysis['secrets_found']),
                            'timestamp': datetime.now().isoformat()
                        }
                    }, f, indent=2, ensure_ascii=False)
                logger.info(f"Report saved to {report_file}")
            
            # Save summary report as text (without emojis for Windows compatibility)
            summary_file = os.path.join(self.target_dirs['reports'], 'summary.txt')
            with open(summary_file, 'w', encoding='utf-8') as f:
                f.write(self.generate_report_text())
            logger.info(f"Summary report saved to {summary_file}")
            
            # Save input endpoints for future attacks
            input_file = os.path.join(self.target_dirs['attacks'], 'input_endpoints.json')
            with open(input_file, 'w', encoding='utf-8') as f:
                json.dump({
                    'input_endpoints': self.get_all_input_endpoints(),
                    'timestamp': datetime.now().isoformat()
                }, f, indent=2, ensure_ascii=False)
            logger.info(f"Input endpoints saved to {input_file}")
                
        except Exception as e:
            logger.error(f"Failed to save data: {e}")

    def categorize_endpoints(self) -> Dict:
        """Categorize endpoints by type and purpose"""
        categories = {
            'authentication': [],
            'api': [],
            'admin': [],
            'dashboard': [],
            'static': [],
            'user_input': [],
            'data_endpoints': [],
            'file_uploads': [],
            'other': []
        }
        
        keywords = {
            'authentication': ['login', 'signin', 'auth', 'register', 'signup', 'logout', 'password', 'reset'],
            'admin': ['admin', 'manage', 'control', 'config', 'setup'],
            'dashboard': ['dashboard', 'home', 'profile', 'account', 'settings'],
            'user_input': ['form', 'input', 'submit', 'post', 'upload'],
            'data_endpoints': ['api', 'data', 'json', 'xml', 'rest', 'graphql'],
            'file_uploads': ['upload', 'import', 'file', 'attachment']
        }
        
        # Categorize URLs
        for url_data in self.endpoints['urls']:
            url = url_data.get('url', '').lower()
            categorized = False
            
            for category, keywords_list in keywords.items():
                if any(keyword in url for keyword in keywords_list):
                    categories[category].append(url_data)
                    categorized = True
                    break
            
            if not categorized:
                if any(ext in url for ext in ['.js', '.css', '.png', '.jpg', '.gif']):
                    categories['static'].append(url_data)
                else:
                    categories['other'].append(url_data)
        
        return categories

    def get_all_input_endpoints(self) -> List[Dict]:
        """Get all endpoints with user input fields"""
        input_endpoints = []
        
        # Check forms
        for form_entry in self.endpoints['forms']:
            form = form_entry.get('form', {})
            if form.get('fields'):
                input_endpoints.append({
                    'type': 'form',
                    'action': form.get('action'),
                    'method': form.get('method'),
                    'fields': form.get('fields'),
                    'input_count': len(form.get('fields', []))
                })
        
        # Check URLs with parameters
        for url_data in self.endpoints['urls']:
            url = url_data.get('url', '')
            if '?' in url:
                # Extract parameters
                params_part = url.split('?')[1]
                param_parts = params_part.split('&')
                param_names = []
                for p in param_parts:
                    if '=' in p:
                        param_names.append(p.split('=')[0])
                if param_names:
                    input_endpoints.append({
                        'type': 'url_params',
                        'url': url,
                        'params': param_names,
                        'param_count': len(param_names)
                    })
        
        return input_endpoints

    def generate_report(self) -> str:
        """Generate a summary report - alias for generate_report_text()"""
        return self.generate_report_text()

    def generate_report_text(self) -> str:
        """Generate a summary report of all findings as text without emojis"""
        report_lines = []
        report_lines.append("=" * 60)
        report_lines.append("VAPT RECONNAISSANCE REPORT")
        report_lines.append("=" * 60)
        report_lines.append(f"Target: {self.target_url}")
        report_lines.append(f"Folder: {self.target_folder}")
        report_lines.append(f"Generated: {datetime.now().isoformat()}")
        report_lines.append("")
        
        # Summary statistics
        report_lines.append("SUMMARY STATISTICS:")
        report_lines.append(f"  - Total URLs discovered: {len(self.endpoints['urls'])}")
        report_lines.append(f"  - Total Forms found: {len(self.endpoints['forms'])}")
        report_lines.append(f"  - Total JS files: {len(self.endpoints['js_files'])}")
        report_lines.append(f"  - Total API endpoints: {len(self.endpoints['api_endpoints'])}")
        report_lines.append(f"  - Secrets found: {len(self.js_analysis['secrets_found'])}")
        report_lines.append("")
        
        # Secrets found
        if self.js_analysis['secrets_found']:
            report_lines.append("SECRETS DISCOVERED (CRITICAL):")
            for secret in self.js_analysis['secrets_found']:
                if isinstance(secret, dict):
                    secret_type = secret.get('type', 'Unknown')
                    secret_value = secret.get('value', 'N/A')
                    secret_file = secret.get('file', 'Unknown')
                    secret_line = secret.get('line', 'N/A')
                else:
                    secret_type = 'Unknown'
                    secret_value = str(secret)
                    secret_file = 'Unknown'
                    secret_line = 'N/A'
                
                report_lines.append(f"  - {secret_type}: {secret_value}")
                report_lines.append(f"    File: {secret_file} (Line: {secret_line})")
            report_lines.append("")
        
        # Authentication endpoints
        auth_endpoints = []
        for e in self.endpoints['urls']:
            if isinstance(e, dict):
                url = e.get('url', '')
                if url and any(keyword in url.lower() for keyword in ['login', 'auth', 'signin']):
                    auth_endpoints.append(e)
        
        if auth_endpoints:
            report_lines.append("AUTHENTICATION ENDPOINTS:")
            for endpoint in auth_endpoints:
                url = endpoint.get('url', str(endpoint)) if isinstance(endpoint, dict) else str(endpoint)
                report_lines.append(f"  - {url}")
            report_lines.append("")
        
        # Admin endpoints
        admin_endpoints = []
        for e in self.endpoints['urls']:
            if isinstance(e, dict):
                url = e.get('url', '')
                if url and any(keyword in url.lower() for keyword in ['admin', 'manage', 'control']):
                    admin_endpoints.append(e)
        
        if admin_endpoints:
            report_lines.append("ADMIN ENDPOINTS (HIGH PRIORITY):")
            for endpoint in admin_endpoints:
                url = endpoint.get('url', str(endpoint)) if isinstance(endpoint, dict) else str(endpoint)
                report_lines.append(f"  - {url}")
            report_lines.append("")
        
        # API endpoints
        if self.endpoints['api_endpoints']:
            report_lines.append("API ENDPOINTS:")
            for api in self.endpoints['api_endpoints']:
                if isinstance(api, dict):
                    method = api.get('method', 'GET')
                    url = api.get('url', str(api))
                else:
                    method = 'GET'
                    url = str(api)
                report_lines.append(f"  - {method} {url}")
            report_lines.append("")
        
        # Input fields (vulnerable endpoints)
        input_endpoints = self.get_all_input_endpoints()
        if input_endpoints:
            report_lines.append("USER INPUT ENDPOINTS (VULNERABLE TO INJECTION):")
            for endpoint in input_endpoints[:10]:  # Show top 10
                if endpoint.get('type') == 'form':
                    action = endpoint.get('action', 'unknown')
                    fields = endpoint.get('fields', [])
                    field_names = []
                    for f in fields:
                        if isinstance(f, dict):
                            field_names.append(f.get('name', ''))
                        else:
                            field_names.append(str(f))
                    report_lines.append(f"  - FORM: {action}")
                    report_lines.append(f"    Fields: {', '.join(field_names) if field_names else 'None'}")
                elif endpoint.get('type') == 'url_params':
                    url = endpoint.get('url', 'unknown')
                    params = endpoint.get('params', [])
                    report_lines.append(f"  - URL: {url}")
                    report_lines.append(f"    Params: {', '.join(params) if params else 'None'}")
            
            if len(input_endpoints) > 10:
                report_lines.append(f"  - ... and {len(input_endpoints) - 10} more input endpoints")
            report_lines.append("")
        
        # Security issues
        security_issues = self._get_security_issues()
        if security_issues:
            report_lines.append("SECURITY ISSUES DETECTED:")
            for issue in security_issues:
                severity = issue.get('severity', 'Unknown')
                issue_type = issue.get('type', 'Unknown')
                if issue_type == 'missing_csrf':
                    report_lines.append(f"  - [{severity}] Missing CSRF protection in form: {issue.get('form_action', 'unknown')}")
                elif issue_type == 'secrets_exposure':
                    report_lines.append(f"  - [{severity}] {issue.get('count', 0)} secrets found in JavaScript files")
            report_lines.append("")
        
        # Recommendations
        report_lines.append("RECOMMENDATIONS:")
        if self.js_analysis['secrets_found']:
            report_lines.append("  WARNING: SECRETS FOUND IN JS FILES - Remove immediately!")
            report_lines.append(f"      -> Check output/{self.target_folder}/js_analysis/analyzed_js.json for details")
        
        if auth_endpoints:
            report_lines.append("  - Test authentication endpoints for:")
            report_lines.append("      -> Brute force attacks")
            report_lines.append("      -> Weak password policies")
            report_lines.append("      -> Session management issues")
        
        if admin_endpoints:
            report_lines.append("  - PRIORITY: Test admin endpoints for:")
            report_lines.append("      -> Insecure direct object references (IDOR)")
            report_lines.append("      -> Broken access control")
            report_lines.append("      -> Privilege escalation")
        
        if input_endpoints:
            report_lines.append("  - PRIORITIZE INPUT ENDPOINTS for:")
            report_lines.append("      -> SQL Injection")
            report_lines.append("      -> Cross-Site Scripting (XSS)")
            report_lines.append("      -> Command Injection")
            report_lines.append("      -> Path Traversal")
        
        if self.endpoints['api_endpoints']:
            report_lines.append("  - TEST API ENDPOINTS for:")
            report_lines.append("      -> Broken object level authorization")
            report_lines.append("      -> Excessive data exposure")
            report_lines.append("      -> Mass assignment")
        
        report_lines.append("  - CHECK SECURITY HEADERS:")
        report_lines.append("      -> Content-Security-Policy")
        report_lines.append("      -> X-Frame-Options")
        report_lines.append("      -> Strict-Transport-Security")
        report_lines.append("      -> X-Content-Type-Options")
        
        report_lines.append("")
        report_lines.append("=" * 60)
        report_lines.append("OUTPUT FILES LOCATION:")
        report_lines.append(f"  - Base Directory: output/{self.target_folder}/")
        report_lines.append(f"  - Endpoints:      output/{self.target_folder}/endpoints/")
        report_lines.append(f"  - JS Analysis:    output/{self.target_folder}/js_analysis/")
        report_lines.append(f"  - Reports:        output/{self.target_folder}/reports/")
        report_lines.append(f"  - Attacks:        output/{self.target_folder}/attacks/")
        report_lines.append("=" * 60)
        report_lines.append("RECONNAISSANCE COMPLETE")
        report_lines.append("=" * 60)
        
        return "\n".join(report_lines)

    def export_for_attacks(self) -> Dict:
        """Export data specifically formatted for attack tools"""
        export_data = {
            'attack_targets': {
                'sql_injection': [],
                'xss': [],
                'command_injection': [],
                'path_traversal': [],
                'idor': [],
                'file_upload': []
            },
            'authenticated_endpoints': [],
            'public_endpoints': []
        }
        
        # Categorize endpoints for specific attacks
        for url_data in self.endpoints['urls']:
            url = url_data.get('url', '')
            method = url_data.get('method', 'GET')
            
            # Check for SQL injection targets (URLs with parameters)
            if '?' in url:
                export_data['attack_targets']['sql_injection'].append({
                    'url': url,
                    'method': method,
                    'params': self._extract_params(url)
                })
            
            # Check for XSS targets (forms with text inputs)
            for form_entry in self.endpoints['forms']:
                form = form_entry.get('form', {})
                fields = form.get('fields', [])
                for field in fields:
                    if isinstance(field, dict):
                        field_type = field.get('type', '')
                        if field_type in ['text', 'search', 'comment', 'message']:
                            export_data['attack_targets']['xss'].append({
                                'url': form.get('action', url),
                                'method': form.get('method', 'GET'),
                                'field': field.get('name', ''),
                                'field_type': field_type
                            })
            
            # Check for IDOR targets (URLs with numeric IDs)
            import re
            if re.search(r'/[0-9]+/', url) or re.search(r'[?&]id=[0-9]+', url):
                export_data['attack_targets']['idor'].append({
                    'url': url,
                    'method': method
                })
        
        return export_data

    def _extract_params(self, url: str) -> List[str]:
        """Extract parameter names from URL"""
        if '?' not in url:
            return []
        
        params_part = url.split('?')[1]
        param_parts = params_part.split('&')
        params = []
        for p in param_parts:
            if '=' in p:
                params.append(p.split('=')[0])
        return params

    def _get_security_issues(self) -> List[Dict]:
        """Get a list of security issues found"""
        issues = []
        
        # Check for secrets exposure
        if self.js_analysis['secrets_found']:
            issues.append({
                'type': 'secrets_exposure',
                'severity': 'Critical',
                'count': len(self.js_analysis['secrets_found']),
                'details': self.js_analysis['secrets_found']
            })
        
        # Check for forms without CSRF
        for form_entry in self.endpoints['forms']:
            form_data = form_entry.get('form', {})
            if isinstance(form_data, dict):
                fields = form_data.get('fields', [])
                has_csrf = False
                for field in fields:
                    if isinstance(field, dict):
                        field_name = field.get('name', '').lower()
                        if 'csrf' in field_name or 'token' in field_name:
                            has_csrf = True
                            break
                if not has_csrf and form_data.get('method', '').upper() == 'POST':
                    issues.append({
                        'type': 'missing_csrf',
                        'severity': 'Medium',
                        'form_action': form_data.get('action', 'unknown')
                    })
        
        return issues

    def print_summary(self):
        """Print a summary to console"""
        print("\n" + "=" * 60)
        print(f"RECONNAISSANCE SUMMARY - {self.target_folder}")
        print("=" * 60)
        print(f"Target: {self.target_url}")
        print(f"Folder: output/{self.target_folder}/")
        print(f"URLs Discovered:   {len(self.endpoints['urls'])}")
        print(f"Forms Found:       {len(self.endpoints['forms'])}")
        print(f"JS Files:          {len(self.endpoints['js_files'])}")
        print(f"API Endpoints:     {len(self.endpoints['api_endpoints'])}")
        print(f"Secrets Found:     {len(self.js_analysis['secrets_found'])}")
        print("=" * 60)
        
        if self.js_analysis['secrets_found']:
            print("\nCRITICAL: Secrets found in JavaScript files!")
            for secret in self.js_analysis['secrets_found'][:3]:  # Show first 3
                if isinstance(secret, dict):
                    print(f"  - {secret.get('type', 'Unknown')}: {secret.get('value', 'N/A')[:50]}...")
            if len(self.js_analysis['secrets_found']) > 3:
                print(f"  - ... and {len(self.js_analysis['secrets_found']) - 3} more")
        
        print(f"\nAll data saved to: output/{self.target_folder}/")
        print("=" * 60 + "\n")

    def get_target_path(self) -> str:
        """Get the target base path"""
        return self.target_base_dir

    def get_file_path(self, filename: str) -> str:
        """Get the full path for a file in the target directory"""
        return os.path.join(self.target_base_dir, filename)