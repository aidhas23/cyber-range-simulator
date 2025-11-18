"""
SIEM-Grade Log Generation System
Produces realistic security event logs with proper categorization and correlation
"""

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import List, Dict, Optional
from enum import Enum
import random


class LogSeverity(Enum):
    """SIEM alert severity levels"""
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class LogCategory(Enum):
    """Security event categories"""
    INTRUSION_DETECTION = "IDS"
    FIREWALL = "FW"
    AUTHENTICATION = "AUTH"
    WEB_APPLICATION = "WAF"
    DATABASE = "DB"
    MALWARE = "MALWARE"
    DATA_LOSS = "DLP"
    NETWORK = "NET"
    ENDPOINT = "EDR"


@dataclass
class LogEvent:
    """Security event with full metadata"""
    timestamp: datetime
    event_id: str
    source_ip: str
    source_host: str
    dest_ip: str
    dest_host: str
    category: LogCategory
    severity: LogSeverity
    message: str
    
    # Enhanced metadata
    action: str = "ALERT"  # ALERT, BLOCK, ALLOW, DETECT
    protocol: str = "TCP"
    port: Optional[int] = None
    user: Optional[str] = None
    signature_id: Optional[str] = None
    
    # Attack framework mapping
    mitre_tactic: Optional[str] = None
    mitre_technique: Optional[str] = None
    
    def to_siem_format(self) -> str:
        """CEF-style SIEM log format"""
        ts = self.timestamp.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
        
        # Build fields
        parts = [
            f"[{ts}]",
            f"[{self.severity.value}]",
            f"[{self.category.value}]",
            f"{self.source_host}({self.source_ip})",
            "→",
            f"{self.dest_host}({self.dest_ip})",
        ]
        
        if self.port:
            parts.append(f":{self.port}")
        
        parts.append(f"| {self.action} |")
        parts.append(self.message)
        
        if self.mitre_technique:
            parts.append(f"| MITRE: {self.mitre_tactic}/{self.mitre_technique}")
        
        return " ".join(parts)
    
    def to_json_dict(self) -> Dict:
        """JSON representation for APIs"""
        return {
            "timestamp": self.timestamp.isoformat(),
            "event_id": self.event_id,
            "source": {"ip": self.source_ip, "host": self.source_host},
            "destination": {"ip": self.dest_ip, "host": self.dest_host},
            "category": self.category.value,
            "severity": self.severity.value,
            "action": self.action,
            "message": self.message,
            "mitre": {
                "tactic": self.mitre_tactic,
                "technique": self.mitre_technique
            } if self.mitre_technique else None
        }


class LogStore:
    """Centralized log storage with analytics"""
    
    def __init__(self):
        self.events: List[LogEvent] = []
        self._event_counter = 1000
        self._start_time = datetime.now()
    
    def add(self, source_host: str, source_ip: str, dest_host: str, dest_ip: str,
            category: LogCategory, severity: LogSeverity, message: str,
            action: str = "ALERT", port: Optional[int] = None,
            mitre_tactic: Optional[str] = None, mitre_technique: Optional[str] = None) -> LogEvent:
        """Add a security event"""
        
        # Generate event ID
        event_id = f"EVT-{self._event_counter:06d}"
        self._event_counter += 1
        
        # Create realistic timestamp progression
        if self.events:
            last_time = self.events[-1].timestamp
            time_delta = timedelta(seconds=random.uniform(0.1, 3.0))
            timestamp = last_time + time_delta
        else:
            timestamp = self._start_time
        
        event = LogEvent(
            timestamp=timestamp,
            event_id=event_id,
            source_ip=source_ip,
            source_host=source_host,
            dest_ip=dest_ip,
            dest_host=dest_host,
            category=category,
            severity=severity,
            message=message,
            action=action,
            port=port,
            mitre_tactic=mitre_tactic,
            mitre_technique=mitre_technique
        )
        
        self.events.append(event)
        return event
    
    def get_by_severity(self, severity: LogSeverity) -> List[LogEvent]:
        """Filter events by severity"""
        return [e for e in self.events if e.severity == severity]
    
    def get_by_category(self, category: LogCategory) -> List[LogEvent]:
        """Filter events by category"""
        return [e for e in self.events if e.category == category]
    
    def get_by_host(self, hostname: str) -> List[LogEvent]:
        """Get all events involving a host"""
        return [e for e in self.events 
                if e.source_host == hostname or e.dest_host == hostname]
    
    def get_attack_chain(self, attacker: str) -> List[LogEvent]:
        """Track attack progression from specific source"""
        return [e for e in self.events if e.source_host == attacker]
    
    def get_statistics(self) -> Dict:
        """Generate log statistics"""
        if not self.events:
            return {}
        
        severity_counts = {}
        for sev in LogSeverity:
            severity_counts[sev.value] = len(self.get_by_severity(sev))
        
        category_counts = {}
        for cat in LogCategory:
            category_counts[cat.value] = len(self.get_by_category(cat))
        
        return {
            "total_events": len(self.events),
            "time_span_seconds": (self.events[-1].timestamp - self.events[0].timestamp).total_seconds(),
            "severity_breakdown": severity_counts,
            "category_breakdown": category_counts,
            "critical_alerts": len(self.get_by_severity(LogSeverity.CRITICAL)),
            "high_alerts": len(self.get_by_severity(LogSeverity.HIGH))
        }
    
    def save(self, path: str = "simulation_logs.txt") -> None:
        """Export logs to file"""
        with open(path, "w", encoding="utf-8") as f:
            # Header
            f.write("=" * 120 + "\n")
            f.write("CYBER RANGE SIMULATOR - SECURITY EVENT LOG\n")
            f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"Total Events: {len(self.events)}\n")
            f.write("=" * 120 + "\n\n")
            
            # Events
            for event in self.events:
                f.write(event.to_siem_format() + "\n")
            
            # Summary
            f.write("\n" + "=" * 120 + "\n")
            f.write("SUMMARY STATISTICS\n")
            f.write("=" * 120 + "\n")
            
            stats = self.get_statistics()
            f.write(f"Critical Alerts: {stats.get('critical_alerts', 0)}\n")
            f.write(f"High Alerts: {stats.get('high_alerts', 0)}\n")
            f.write(f"Duration: {stats.get('time_span_seconds', 0):.1f} seconds\n")
    
    def save_json(self, path: str = "simulation_logs.json") -> None:
        """Export logs as JSON"""
        import json
        
        data = {
            "metadata": {
                "generated": datetime.now().isoformat(),
                "total_events": len(self.events)
            },
            "events": [e.to_json_dict() for e in self.events],
            "statistics": self.get_statistics()
        }
        
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)


class LogGenerator:
    """Helper class for generating realistic log messages"""
    
    @staticmethod
    def benign_web_request() -> str:
        """Normal web traffic"""
        paths = ["/dashboard", "/api/data", "/login", "/profile", "/settings"]
        codes = [200, 304]
        return f"GET {random.choice(paths)} {random.choice(codes)} OK"
    
    @staticmethod
    def benign_auth() -> str:
        """Successful authentication"""
        users = ["alice.smith", "bob.jones", "carol.white"]
        return f"User {random.choice(users)} authenticated successfully"
    
    @staticmethod
    def port_scan_detected(ports: List[int]) -> str:
        """Port scanning activity"""
        return f"Port scan detected on {len(ports)} ports: {', '.join(map(str, ports[:5]))}{'...' if len(ports) > 5 else ''}"
    
    @staticmethod
    def brute_force_attempt(attempts: int) -> str:
        """Brute force attack"""
        return f"Brute force detected: {attempts} failed login attempts in 60 seconds"
    
    @staticmethod
    def sql_injection(payload: str) -> str:
        """SQL injection attempt"""
        return f"SQL injection pattern detected in request: {payload}"
    
    @staticmethod
    def malware_detected(hash_val: str) -> str:
        """Malware detection"""
        return f"Malicious file detected: SHA256={hash_val}"
    
    @staticmethod
    def data_exfiltration(bytes_transferred: int) -> str:
        """Data exfiltration"""
        mb = bytes_transferred / (1024 * 1024)
        return f"Large data transfer detected: {mb:.1f} MB to external IP"
    
    @staticmethod
    def lateral_movement(method: str) -> str:
        """Lateral movement technique"""
        return f"Lateral movement detected using {method}"