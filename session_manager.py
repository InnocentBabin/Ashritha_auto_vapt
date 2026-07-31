import json
import time
import uuid
import redis
from typing import Optional, Dict, Any
from dataclasses import dataclass, asdict
import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

@dataclass
class SessionContext:
    """Represents a complete session context for an authenticated user"""
    session_id: str
    cookies: Dict[str, str]
    headers: Dict[str, str]
    username: str
    expires_at: float
    is_valid: bool = True
    login_url: str = ""
    csrf_token: str = ""

    def to_json(self) -> str:
        return json.dumps(asdict(self))

    @classmethod
    def from_json(cls, data: str) -> 'SessionContext':
        try:
            dict_data = json.loads(data)
            return cls(**dict_data)
        except (json.JSONDecodeError, TypeError) as e:
            logger.error(f"Failed to deserialize session: {e}")
            return None

class SessionManager:
    """Manages session storage and retrieval using Redis with distributed locking"""
    
    def __init__(self, redis_host: str = 'localhost', 
                 redis_port: int = 6379, 
                 redis_db: int = 0,
                 ttl_seconds: int = 3600,
                 refresh_threshold: int = 300):
        
        self.redis_client = redis.Redis(
            host=redis_host, 
            port=redis_port, 
            db=redis_db,
            decode_responses=True,
            socket_connect_timeout=5,
            socket_timeout=5
        )
        self.ttl_seconds = ttl_seconds
        self.refresh_threshold = refresh_threshold
        
        # Test Redis connection
        try:
            self.redis_client.ping()
            logger.info("Successfully connected to Redis")
        except redis.ConnectionError as e:
            logger.warning(f"Redis connection failed: {e}. Sessions will not be persisted.")
            self.redis_client = None

    def get_session(self, username: str, role: str = 'default') -> Optional[SessionContext]:
        """Retrieve an existing session from Redis"""
        if not self.redis_client:
            return None
            
        redis_key = f"vapt:session:{role}:{username}"
        session_json = self.redis_client.get(redis_key)
        
        if session_json:
            try:
                session = SessionContext.from_json(session_json)
                if session and self._validate_session(session):
                    logger.info(f"Session retrieved from Redis for user: {username}")
                    return session
            except Exception as e:
                logger.error(f"Error retrieving session: {e}")
        return None

    def store_session(self, session: SessionContext, role: str = 'default') -> bool:
        """Store a session in Redis with TTL"""
        if not self.redis_client:
            return False
            
        try:
            redis_key = f"vapt:session:{role}:{session.username}"
            self.redis_client.setex(
                name=redis_key,
                time=self.ttl_seconds,
                value=session.to_json()
            )
            logger.info(f"Session stored in Redis for user: {session.username}")
            return True
        except Exception as e:
            logger.error(f"Error storing session: {e}")
            return False

    def refresh_session(self, username: str, role: str = 'default') -> Optional[SessionContext]:
        """Refresh an existing session by updating its expiry time"""
        if not self.redis_client:
            return None
            
        redis_key = f"vapt:session:{role}:{username}"
        session_json = self.redis_client.get(redis_key)
        
        if session_json:
            try:
                session = SessionContext.from_json(session_json)
                if session:
                    session.expires_at = time.time() + self.ttl_seconds
                    self.redis_client.setex(redis_key, self.ttl_seconds, session.to_json())
                    logger.info(f"Session refreshed for user: {username}")
                    return session
            except Exception as e:
                logger.error(f"Error refreshing session: {e}")
        return None

    def invalidate_session(self, username: str, role: str = 'default') -> bool:
        """Invalidate/delete a session from Redis"""
        if not self.redis_client:
            return False
            
        try:
            redis_key = f"vapt:session:{role}:{username}"
            self.redis_client.delete(redis_key)
            logger.info(f"Session invalidated for user: {username}")
            return True
        except Exception as e:
            logger.error(f"Error invalidating session: {e}")
            return False

    def acquire_lock(self, username: str, role: str = 'default', timeout: int = 10) -> Optional[str]:
        """Acquire a distributed lock to prevent concurrent logins"""
        if not self.redis_client:
            return str(uuid.uuid4())
            
        lock_key = f"vapt:lock:{role}:{username}"
        lock_value = str(uuid.uuid4())
        
        # Try to acquire lock with SET NX (only if not exists)
        acquired = self.redis_client.set(lock_key, lock_value, nx=True, ex=timeout)
        
        if acquired:
            logger.debug(f"Lock acquired for user: {username}")
            return lock_value
        else:
            logger.debug(f"Lock already held for user: {username}")
            return None

    def release_lock(self, username: str, role: str = 'default', lock_value: str = None) -> bool:
        """Release a distributed lock"""
        if not self.redis_client:
            return True
            
        lock_key = f"vapt:lock:{role}:{username}"
        
        if lock_value:
            # Only delete if the lock value matches (prevent accidental deletion)
            current_value = self.redis_client.get(lock_key)
            if current_value == lock_value:
                self.redis_client.delete(lock_key)
                logger.debug(f"Lock released for user: {username}")
                return True
        else:
            self.redis_client.delete(lock_key)
            return True
        return False

    def _validate_session(self, session: SessionContext) -> bool:
        """Check if a session is still valid and not expired"""
        if not session.is_valid:
            return False
            
        current_time = time.time()
        if session.expires_at <= current_time:
            logger.info(f"Session expired for user: {session.username}")
            return False
            
        return True

    def wait_for_session(self, username: str, role: str = 'default', timeout: int = 30) -> Optional[SessionContext]:
        """Wait for another process to complete login and return the session"""
        start_time = time.time()
        
        while time.time() - start_time < timeout:
            session = self.get_session(username, role)
            if session:
                return session
            time.sleep(1)
        
        logger.warning(f"Timeout waiting for session for user: {username}")
        return None