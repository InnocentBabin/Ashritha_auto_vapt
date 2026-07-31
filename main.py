#!/usr/bin/env python3
"""
VAPT Reconnaissance & Discovery Tool
Usage: python main.py recon https://target.com -u username -p password
"""

import warnings
import urllib3
import click
import logging
import sys
import os
import yaml
from datetime import datetime
from colorama import init, Fore, Style
import json
import requests
from requests.packages.urllib3.exceptions import InsecureRequestWarning

# Suppress SSL warnings globally
warnings.filterwarnings('ignore', message='Unverified HTTPS request')
warnings.filterwarnings('ignore', category=InsecureRequestWarning)
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

from login_engine import LoginEngine
from session_manager import SessionManager, SessionContext
from recon_engine import ReconEngine
from endpoint_storage import EndpointStorage

init(autoreset=True)

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)
logger = logging.getLogger(__name__)


class VAPTReconCLI:
    """Main CLI class for VAPT Recon"""
    
    def __init__(self, config_path: str = 'config.yaml'):
        self.config = self._load_config(config_path)
        self.session_manager = SessionManager(**self.config.get('session', {}))
        
    def _load_config(self, config_path: str) -> dict:
        """Load configuration from YAML file"""
        default_config = {
            'session': {
                'ttl_seconds': 3600,
                'refresh_threshold': 300,
                'redis_host': 'localhost',
                'redis_port': 6379,
                'redis_db': 0
            },
            'recon': {
                'max_depth': 5,
                'max_pages': 1000,
                'timeout_seconds': 30,
                'concurrent_requests': 10,
                'user_agent': 'VAPT-Recon-Bot/1.0',
                'ignore_extensions': [
                    '.jpg', '.jpeg', '.png', '.gif', '.mp4', '.mp3', 
                    '.pdf', '.doc', '.docx', '.ico', '.svg', '.woff', '.ttf', '.eot'
                ],
                'priority_endpoints': [
                    '/api/', '/rest/', '/graphql', '/admin', 
                    '/dashboard', '/swagger', '/docs', '/v1/', '/v2/'
                ]
            },
            'js_analysis': {
                'secrets_patterns': {
                    'api_key': [
                        r'[a-zA-Z0-9]{32,}',
                        r'AIza[0-9A-Za-z-_]{35}',
                        r'sk-[a-zA-Z0-9]{48}',
                        r'sk_live_[a-zA-Z0-9]{24}',
                        r'pk_live_[a-zA-Z0-9]{24}',
                        r'AKIA[0-9A-Z]{16}',
                        r'secret_[a-zA-Z0-9]{32}',
                        r'token_[a-zA-Z0-9]{32}'
                    ],
                    'credentials': [
                        r'password\s*[:=]\s*["\']([^"\']+)["\']',
                        r'username\s*[:=]\s*["\']([^"\']+)["\']',
                        r'auth\s*[:=]\s*["\']([^"\']+)["\']',
                        r'authorization\s*[:=]\s*["\']([^"\']+)["\']',
                        r'Basic\s+[a-zA-Z0-9+/=]{20,}',
                        r'Bearer\s+[a-zA-Z0-9._-]{20,}'
                    ],
                    'cloud_services': [
                        r'twilio\.(accountSid|authToken)\s*[:=]\s*["\']([^"\']+)["\']',
                        r'SENDGRID_API_KEY\s*[:=]\s*["\']([^"\']+)["\']',
                        r'AZURE_[A-Z_]+_KEY\s*[:=]\s*["\']([^"\']+)["\']',
                        r'AWS_[A-Z_]+_KEY\s*[:=]\s*["\']([^"\']+)["\']',
                        r'GCP_[A-Z_]+_KEY\s*[:=]\s*["\']([^"\']+)["\']',
                        r'openai\s*[:=]\s*["\']([^"\']+)["\']',
                        r'huggingface\s*[:=]\s*["\']([^"\']+)["\']',
                        r'STRIPE_[A-Z_]+_KEY\s*[:=]\s*["\']([^"\']+)["\']',
                        r'GITHUB_[A-Z_]+_KEY\s*[:=]\s*["\']([^"\']+)["\']'
                    ]
                }
            },
            'storage': {
                'endpoints_file': 'endpoints/all_endpoints.json',
                'categorized_file': 'endpoints/categorized_endpoints.json',
                'js_analysis_file': 'js_analysis/analyzed_js.json',
                'forms_file': 'endpoints/forms.json',
                'report_file': 'reports/recon_report.json'
            }
        }
        
        try:
            if os.path.exists(config_path):
                with open(config_path, 'r') as f:
                    config = yaml.safe_load(f)
                    # Merge with default config
                    for key, value in default_config.items():
                        if key not in config:
                            config[key] = value
                        elif isinstance(value, dict):
                            # Deep merge for nested dicts
                            for sub_key, sub_value in value.items():
                                if sub_key not in config[key]:
                                    config[key][sub_key] = sub_value
                    return config
            else:
                logger.warning(f"Config file {config_path} not found, using defaults")
                return default_config
        except Exception as e:
            logger.warning(f"Error loading config: {e}, using defaults")
            return default_config

    def recon(self, target_url: str, username: str = None, password: str = None, 
              role: str = 'default', force_login: bool = False) -> bool:
        """Run reconnaissance on a target"""
        
        print(f"\n{Fore.CYAN}{'='*60}")
        print(f"{Fore.YELLOW}🔍 VAPT Reconnaissance Engine")
        print(f"{Fore.CYAN}{'='*60}")
        print(f"{Fore.WHITE}Target: {Fore.GREEN}{target_url}")
        print(f"{Fore.CYAN}{'='*60}\n")
        
        # Get session
        session = None
        if username and password:
            # Try to get existing session
            existing_session = self.session_manager.get_session(username, role)
            
            if existing_session and not force_login:
                session = existing_session
                print(f"{Fore.GREEN}✅ Using existing session for {username}")
            else:
                # Perform login
                print(f"{Fore.WHITE}🔐 Logging in as {username}...")
                login_engine = LoginEngine(self.config)
                result = login_engine.login(target_url, username, password)
                
                if result:
                    session = SessionContext(
                        session_id=f"{role}_{username}_{int(datetime.now().timestamp())}",
                        cookies=result.get('cookies', {}),
                        headers=result.get('headers', {}),
                        username=username,
                        expires_at=datetime.now().timestamp() + 3600,
                        login_url=target_url
                    )
                    self.session_manager.store_session(session, role)
                    print(f"{Fore.GREEN}✅ Login successful!")
                else:
                    print(f"{Fore.RED}❌ Login failed")
                    return False
        
        # Create requests session with authentication and SSL disabled
        http_session = requests.Session()
        http_session.verify = False  # Disable SSL verification for VAPT
        
        # Set headers
        http_session.headers.update({
            'User-Agent': self.config.get('recon', {}).get('user_agent', 
                'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'),
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8',
            'Accept-Language': 'en-US,en;q=0.5',
            'Accept-Encoding': 'gzip, deflate, br',
            'Connection': 'keep-alive',
            'Upgrade-Insecure-Requests': '1'
        })
        
        if session:
            http_session.cookies.update(session.cookies)
            http_session.headers.update(session.headers)
            print(f"{Fore.GREEN}✅ Using authenticated session\n")
        else:
            print(f"{Fore.YELLOW}⚠️  Running without authentication (public endpoints only)\n")
        
        # Initialize storage with target URL
        storage = EndpointStorage(self.config, target_url)
        
        # Initialize recon engine
        recon_engine = ReconEngine(self.config, storage, http_session)
        
        # Start discovery
        print(f"{Fore.WHITE}🚀 Starting discovery...")
        start_time = datetime.now()
        
        try:
            results = recon_engine.discover(target_url)
            
            end_time = datetime.now()
            duration = (end_time - start_time).total_seconds()
            
            # Display summary
            print(f"\n{Fore.CYAN}{'='*60}")
            print(f"{Fore.GREEN}✅ Reconnaissance Complete!")
            print(f"{Fore.CYAN}{'='*60}")
            print(f"{Fore.WHITE}📊 Statistics:")
            print(f"  {Fore.GREEN}• URLs Visited:      {results.get('visited', 0)}")
            print(f"  {Fore.GREEN}• URLs Discovered:   {results.get('discovered', 0)}")
            print(f"  {Fore.GREEN}• JS Files Analyzed: {results.get('js_files', 0)}")
            print(f"  {Fore.GREEN}• Secrets Found:     {results.get('secrets', 0)}")
            print(f"  {Fore.GREEN}• Duration:          {duration:.2f} seconds")
            print(f"{Fore.CYAN}{'='*60}")
            
            # Show critical findings
            if results.get('secrets', 0) > 0:
                print(f"\n{Fore.RED}⚠️  {results['secrets']} SECRETS FOUND - Check output/{storage.target_folder}/js_analysis/analyzed_js.json")
            
            # Display output location
            print(f"\n{Fore.WHITE}📁 Output Directory:")
            print(f"  {Fore.GREEN}output/{storage.target_folder}/")
            
            print(f"\n{Fore.WHITE}📄 Full report saved to:")
            print(f"  {Fore.GREEN}output/{storage.target_folder}/reports/summary.txt")
            
            print(f"{Fore.CYAN}{'='*60}\n")
            
            # Print JS Analysis Summary
            if recon_engine.js_analyzer:
                recon_engine.js_analyzer.print_summary()
            
            return True
            
        except KeyboardInterrupt:
            print(f"\n{Fore.YELLOW}⚠️  Recon stopped by user")
            storage.save()
            return False
        except Exception as e:
            print(f"{Fore.RED}❌ Recon failed: {e}")
            logger.error(f"Recon error: {e}", exc_info=True)
            storage.save()
            return False


@click.group()
def cli():
    """VAPT Reconnaissance & Discovery Tool"""
    pass


@cli.command()
@click.argument('target_url')
@click.option('-u', '--username', help='Username for authentication')
@click.option('-p', '--password', help='Password for authentication')
@click.option('-r', '--role', default='default', help='Role for session (default: default)')
@click.option('-f', '--force', is_flag=True, help='Force fresh login')
@click.option('--config', default='config.yaml', help='Configuration file path')
@click.option('--verbose', is_flag=True, help='Enable verbose logging')
def recon(target_url, username, password, role, force, config, verbose):
    """
    Run reconnaissance on a target URL
    
    Example:
        python main.py recon https://example.com -u admin -p password123
        
        python main.py recon https://example.com --force
        
        python main.py recon https://example.com -u admin -p password123 --verbose
    """
    if verbose:
        logging.getLogger().setLevel(logging.DEBUG)
    
    cli = VAPTReconCLI(config)
    success = cli.recon(target_url, username, password, role, force)
    sys.exit(0 if success else 1)


@cli.command()
@click.argument('report_file', default='output/reports/recon_report.json')
@click.option('--format', default='summary', help='Output format: summary, json, or csv')
def report(report_file, format):
    """
    Generate detailed report from recon results
    
    Example:
        python main.py report
        
        python main.py report output/reports/recon_report.json --format json
    """
    try:
        with open(report_file, 'r', encoding='utf-8') as f:
            data = json.load(f)
        
        if format == 'json':
            print(json.dumps(data, indent=2))
        elif format == 'csv':
            print("Category,Count,Details")
            # Simplified CSV output
            print("URLs," + str(data.get('metadata', {}).get('total_urls_visited', 0)) + ",")
            print("Secrets," + str(data.get('metadata', {}).get('secrets_found', 0)) + ",")
        else:
            # Summary format
            print(data.get('report', 'No report available'))
    except FileNotFoundError:
        print(f"Report file not found: {report_file}")
        sys.exit(1)
    except Exception as e:
        print(f"Error reading report: {e}")
        sys.exit(1)


@cli.command()
@click.argument('target_url')
@click.option('-u', '--username', help='Username for authentication')
@click.option('-p', '--password', help='Password for authentication')
@click.option('--config', default='config.yaml', help='Configuration file path')
def quick(target_url, username, password, config):
    """
    Quick scan - runs recon with default settings
    
    Example:
        python main.py quick https://example.com -u admin -p password123
    """
    # Call recon with default settings
    recon(target_url, username, password, 'default', False, config, False)


if __name__ == '__main__':
    cli()