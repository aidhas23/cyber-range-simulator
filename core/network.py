"""
Enhanced Network Modeling with Threat Intelligence
Supports multi-zone architecture, vulnerability scoring, and attack surface analysis
"""

from dataclasses import dataclass, field
from typing import List, Dict, Set, Optional
from enum import Enum


class Severity(Enum):
    """CVE-style severity levels"""
    CRITICAL = 4
    HIGH = 3
    MEDIUM = 2
    LOW = 1
    INFO = 0


class Zone(Enum):
    """Network security zones"""
    INTERNET = "internet"
    PERIMETER = "perimeter"
    DMZ = "dmz"
    INTERNAL = "internal"
    SECURE = "secure"


@dataclass
class Vulnerability:
    """Represents a security vulnerability"""
    cve_id: str
    name: str
    severity: Severity
    exploitable: bool = True
    cvss_score: float = 0.0
    
    def exploit_probability(self) -> float:
        """Calculate likelihood of successful exploitation"""
        if not self.exploitable:
            return 0.0
        return min(1.0, self.cvss_score / 10.0)


@dataclass
class Service:
    """Network service with security properties"""
    name: str
    port: int
    protocol: str = "TCP"
    exposed: bool = True
    encrypted: bool = False
    authenticated: bool = False
    vulnerabilities: List[Vulnerability] = field(default_factory=list)
    
    def attack_surface_score(self) -> int:
        """Calculate attack surface contribution (0-100)"""
        score = 20 if self.exposed else 5
        if not self.encrypted:
            score += 15
        if not self.authenticated:
            score += 10
        score += sum(v.severity.value * 5 for v in self.vulnerabilities)
        return min(100, score)


@dataclass
class Host:
    """Network host with advanced security metrics"""
    name: str
    ip: str
    role: str
    zone: Zone
    services: List[Service] = field(default_factory=list)
    vulnerabilities: List[Vulnerability] = field(default_factory=list)
    
    # Security state
    compromised: bool = False
    data_exfiltrated: bool = False
    persistence_established: bool = False
    
    # Metrics
    risk_score: int = 0
    attack_surface: int = 0
    connections_in: int = 0
    connections_out: int = 0
    
    # Metadata
    tags: Set[str] = field(default_factory=set)
    os: str = "Linux"
    criticality: str = "MEDIUM"  # LOW, MEDIUM, HIGH, CRITICAL
    
    def add_service(self, name: str, port: int, protocol: str = "TCP", 
                   exposed: bool = True, encrypted: bool = False) -> Service:
        """Add a service and return reference"""
        svc = Service(name, port, protocol, exposed, encrypted)
        self.services.append(svc)
        self._recalculate_metrics()
        return svc
    
    def add_vulnerability(self, cve_id: str, name: str, severity: Severity, 
                         cvss: float = 0.0) -> None:
        """Register a vulnerability"""
        vuln = Vulnerability(cve_id, name, severity, True, cvss)
        self.vulnerabilities.append(vuln)
        self.tags.add(f"VULN_{severity.name}")
        self._recalculate_metrics()
    
    def add_risk(self, amount: int, reason: str = "") -> None:
        """Increase risk score with auto-compromise detection"""
        self.risk_score = min(100, self.risk_score + amount)
        
        # Auto-compromise at critical thresholds
        if self.risk_score >= 75 and not self.compromised:
            self.compromised = True
            self.tags.add("COMPROMISED")
        
        if self.risk_score >= 90:
            self.persistence_established = True
            self.tags.add("PERSISTENT_ACCESS")
    
    def _recalculate_metrics(self) -> None:
        """Recalculate attack surface and base risk"""
        self.attack_surface = sum(s.attack_surface_score() for s in self.services)
        
        # Base risk from vulnerabilities
        vuln_risk = sum(v.severity.value * 8 for v in self.vulnerabilities)
        self.risk_score = min(100, vuln_risk)
    
    def label(self) -> str:
        """Generate graph label"""
        status = "⚠ COMPROMISED" if self.compromised else f"Risk: {self.risk_score}"
        return f"{self.name}\n{self.ip}\n{status}"
    
    def get_critical_vulns(self) -> List[Vulnerability]:
        """Get high-severity vulnerabilities"""
        return [v for v in self.vulnerabilities 
                if v.severity in (Severity.CRITICAL, Severity.HIGH)]


@dataclass
class Connection:
    """Network connection with firewall rules"""
    src: str
    dst: str
    allowed: bool = True
    ports: List[int] = field(default_factory=list)
    protocol: str = "TCP"
    rule_name: str = ""
    encrypted: bool = False
    
    def label(self) -> str:
        """Generate edge label"""
        ports_str = f":{','.join(map(str, self.ports))}" if self.ports else ""
        encrypt_str = "🔒" if self.encrypted else ""
        return f"{self.protocol}{ports_str} {encrypt_str}"


@dataclass
class Network:
    """Complete network topology with security zones"""
    hosts: Dict[str, Host]
    connections: List[Connection]
    
    def get_hosts_by_zone(self, zone: Zone) -> List[Host]:
        """Filter hosts by security zone"""
        return [h for h in self.hosts.values() if h.zone == zone]
    
    def get_compromised_hosts(self) -> List[Host]:
        """Get all compromised systems"""
        return [h for h in self.hosts.values() if h.compromised]
    
    def get_critical_hosts(self) -> List[Host]:
        """Get high-value targets"""
        return [h for h in self.hosts.values() if h.criticality == "CRITICAL"]
    
    def calculate_network_risk(self) -> float:
        """Overall network security posture (0-100)"""
        if not self.hosts:
            return 0.0
        
        total_risk = sum(h.risk_score for h in self.hosts.values())
        compromised_penalty = len(self.get_compromised_hosts()) * 25
        
        return min(100.0, (total_risk / len(self.hosts)) + compromised_penalty)
    
    @staticmethod
    def create_enterprise_network() -> "Network":
        """
        Build a realistic enterprise network:
        - Internet: External attacker
        - Perimeter: Firewall, IDS
        - DMZ: Web servers, mail gateway
        - Internal: User workstations, file servers
        - Secure: Database servers, domain controller
        """
        
        # === INTERNET ===
        attacker = Host("ATTACKER", "203.0.113.50", "attacker", Zone.INTERNET)
        attacker.os = "Kali Linux"
        attacker.tags.add("THREAT_ACTOR")
        
        # === PERIMETER ===
        firewall = Host("FIREWALL-01", "10.0.0.1", "firewall", Zone.PERIMETER)
        firewall.criticality = "CRITICAL"
        firewall.add_service("admin", 443, encrypted=True)
        
        ids = Host("IDS-SENSOR", "10.0.0.2", "ids", Zone.PERIMETER)
        ids.add_service("monitor", 161)
        
        # === DMZ ===
        web = Host("WEB-SRV-01", "10.1.0.10", "web_server", Zone.DMZ)
        web.os = "Ubuntu 20.04"
        web.criticality = "HIGH"
        web_http = web.add_service("http", 80, exposed=True, encrypted=False)
        web_https = web.add_service("https", 443, exposed=True, encrypted=True)
        
        # Critical web vulnerabilities
        web.add_vulnerability("CVE-2023-1234", "SQL Injection", Severity.CRITICAL, 9.8)
        web.add_vulnerability("CVE-2023-5678", "Weak Authentication", Severity.HIGH, 7.5)
        web.tags.update(["PUBLIC_FACING", "VULN_SQLI", "WEAK_AUTH"])
        
        mail_gw = Host("MAIL-GW", "10.1.0.20", "mail_gateway", Zone.DMZ)
        mail_gw.add_service("smtp", 25, exposed=True)
        mail_gw.add_service("imap", 993, encrypted=True)
        
        # === INTERNAL ===
        user_pc = Host("USER-PC-042", "10.2.0.50", "workstation", Zone.INTERNAL)
        user_pc.os = "Windows 10"
        user_pc.add_service("smb", 445)
        user_pc.add_vulnerability("CVE-2023-9999", "Phishing Susceptible", Severity.MEDIUM, 5.0)
        user_pc.tags.add("END_USER")
        
        file_srv = Host("FILE-SRV-01", "10.2.0.100", "file_server", Zone.INTERNAL)
        file_srv.os = "Windows Server 2019"
        file_srv.criticality = "HIGH"
        file_srv.add_service("smb", 445)
        file_srv.add_service("rdp", 3389)
        file_srv.tags.add("SENSITIVE_DATA")
        
        # === SECURE ZONE ===
        db = Host("DB-SRV-01", "10.3.0.20", "database", Zone.SECURE)
        db.os = "RedHat Enterprise Linux"
        db.criticality = "CRITICAL"
        db.add_service("mysql", 3306, exposed=False, encrypted=True)
        db.add_service("backup", 3307, exposed=False)
        db.tags.update(["SENSITIVE_DATA", "PII", "FINANCIAL_DATA"])
        
        dc = Host("DC-01", "10.3.0.10", "domain_controller", Zone.SECURE)
        dc.os = "Windows Server 2022"
        dc.criticality = "CRITICAL"
        dc.add_service("ldap", 389)
        dc.add_service("kerberos", 88)
        dc.tags.add("IDENTITY_PROVIDER")
        
        # Collect all hosts
        all_hosts = [attacker, firewall, ids, web, mail_gw, user_pc, file_srv, db, dc]
        hosts_dict = {h.name: h for h in all_hosts}
        
        # === CONNECTIONS (Firewall Rules) ===
        connections = [
            # Internet -> DMZ (public services)
            Connection("ATTACKER", "WEB-SRV-01", True, [80, 443], "TCP", "Allow_HTTP_HTTPS", False),
            Connection("ATTACKER", "MAIL-GW", True, [25, 993], "TCP", "Allow_Email", True),
            
            # Internet -> Internal (BLOCKED)
            Connection("ATTACKER", "USER-PC-042", False, [], "TCP", "Deny_Direct_Internal"),
            Connection("ATTACKER", "DB-SRV-01", False, [], "TCP", "Deny_Direct_DB"),
            
            # DMZ -> Internal (app traffic)
            Connection("WEB-SRV-01", "DB-SRV-01", True, [3306], "TCP", "App_DB_Access", True),
            Connection("WEB-SRV-01", "FILE-SRV-01", False, [], "TCP", "Deny_Web_To_FileServer"),
            
            # Internal -> DMZ
            Connection("USER-PC-042", "WEB-SRV-01", True, [80, 443], "TCP", "User_Web_Access"),
            Connection("USER-PC-042", "FILE-SRV-01", True, [445], "TCP", "User_File_Access"),
            
            # Internal -> Secure
            Connection("FILE-SRV-01", "DB-SRV-01", True, [3306], "TCP", "Backup_DB_Access", True),
            Connection("USER-PC-042", "DC-01", True, [88, 389], "TCP", "User_Auth"),
            
            # Management
            Connection("USER-PC-042", "FIREWALL-01", False, [443], "TCP", "Deny_User_FW_Admin"),
        ]
        
        return Network(hosts=hosts_dict, connections=connections)