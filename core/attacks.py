"""
Advanced Attack Simulation Engine
Implements 8 realistic attack techniques with MITRE ATT&CK mapping
"""

import random
from typing import Optional
from core.network import Network, Host
from core.logs import LogStore, LogSeverity, LogCategory, LogGenerator


class AttackSimulator:
    """
    Simulates sophisticated cyber attacks with realistic progression
    """
    
    def __init__(self, network: Network, logs: LogStore):
        self.network = network
        self.logs = logs
        self.attacker = network.hosts.get("ATTACKER")
        
        # Track attack state
        self.current_pivot_host: Optional[str] = None
        self.credentials_obtained = False
        self.exploit_used = False
    
    def execute_random_action(self) -> None:
        """Execute a random attack or benign action"""
        
        # 30% chance of benign traffic
        if random.random() < 0.3:
            self._benign_activity()
            return
        
        # Attack selection based on progression
        if not self.exploit_used:
            # Early phase: reconnaissance and initial access
            action = random.choice([
                "port_scan",
                "vuln_scan", 
                "web_exploit",
                "brute_force"
            ])
        elif not self.current_pivot_host:
            # Mid phase: establish foothold
            action = random.choice([
                "web_exploit",
                "brute_force",
                "sql_injection"
            ])
        else:
            # Late phase: lateral movement and objectives
            action = random.choice([
                "lateral_movement",
                "privilege_escalation",
                "data_exfiltration",
                "ransomware"
            ])
        
        # Execute attack
        attack_methods = {
            "port_scan": self._port_scan,
            "vuln_scan": self._vulnerability_scan,
            "web_exploit": self._web_exploit,
            "brute_force": self._brute_force_attack,
            "sql_injection": self._sql_injection,
            "lateral_movement": self._lateral_movement,
            "privilege_escalation": self._privilege_escalation,
            "data_exfiltration": self._data_exfiltration,
            "ransomware": self._ransomware_attack
        }
        
        attack_methods[action]()
    
    # ==================== BENIGN TRAFFIC ====================
    
    def _benign_activity(self) -> None:
        """Simulate normal business operations"""
        scenarios = [
            self._user_web_browsing,
            self._legitimate_auth,
            self._file_access,
            self._email_activity
        ]
        random.choice(scenarios)()
    
    def _user_web_browsing(self) -> None:
        """Normal user browsing web application"""
        user = self.network.hosts.get("USER-PC-042")
        web = self.network.hosts.get("WEB-SRV-01")
        
        if user and web:
            self.logs.add(
                source_host=user.name,
                source_ip=user.ip,
                dest_host=web.name,
                dest_ip=web.ip,
                category=LogCategory.WEB_APPLICATION,
                severity=LogSeverity.INFO,
                message=LogGenerator.benign_web_request(),
                action="ALLOW",
                port=443
            )
    
    def _legitimate_auth(self) -> None:
        """Successful user authentication"""
        user = self.network.hosts.get("USER-PC-042")
        dc = self.network.hosts.get("DC-01")
        
        if user and dc:
            self.logs.add(
                source_host=user.name,
                source_ip=user.ip,
                dest_host=dc.name,
                dest_ip=dc.ip,
                category=LogCategory.AUTHENTICATION,
                severity=LogSeverity.INFO,
                message=LogGenerator.benign_auth(),
                action="ALLOW",
                port=88
            )
    
    def _file_access(self) -> None:
        """Normal file server access"""
        user = self.network.hosts.get("USER-PC-042")
        file_srv = self.network.hosts.get("FILE-SRV-01")
        
        if user and file_srv:
            self.logs.add(
                source_host=user.name,
                source_ip=user.ip,
                dest_host=file_srv.name,
                dest_ip=file_srv.ip,
                category=LogCategory.NETWORK,
                severity=LogSeverity.INFO,
                message="SMB file read: \\\\shared\\documents\\report.docx",
                action="ALLOW",
                port=445
            )
    
    def _email_activity(self) -> None:
        """Email traffic"""
        user = self.network.hosts.get("USER-PC-042")
        mail = self.network.hosts.get("MAIL-GW")
        
        if user and mail:
            self.logs.add(
                source_host=user.name,
                source_ip=user.ip,
                dest_host=mail.name,
                dest_ip=mail.ip,
                category=LogCategory.NETWORK,
                severity=LogSeverity.INFO,
                message="IMAP: Received 3 new messages",
                action="ALLOW",
                port=993
            )
    
    # ==================== RECONNAISSANCE ====================
    
    def _port_scan(self) -> None:
        """Network port scanning (MITRE: T1046)"""
        web = self.network.hosts.get("WEB-SRV-01")
        
        if not web or not self.attacker:
            return
        
        open_ports = [s.port for s in web.services if s.exposed]
        
        self.logs.add(
            source_host=self.attacker.name,
            source_ip=self.attacker.ip,
            dest_host=web.name,
            dest_ip=web.ip,
            category=LogCategory.INTRUSION_DETECTION,
            severity=LogSeverity.MEDIUM,
            message=LogGenerator.port_scan_detected(open_ports),
            action="DETECT",
            mitre_tactic="Discovery",
            mitre_technique="T1046"
        )
        
        web.add_risk(8, "Port scan reconnaissance")
    
    def _vulnerability_scan(self) -> None:
        """Automated vulnerability scanning"""
        web = self.network.hosts.get("WEB-SRV-01")
        
        if not web or not self.attacker:
            return
        
        vulns_found = [v.cve_id for v in web.vulnerabilities[:2]]
        
        self.logs.add(
            source_host=self.attacker.name,
            source_ip=self.attacker.ip,
            dest_host=web.name,
            dest_ip=web.ip,
            category=LogCategory.INTRUSION_DETECTION,
            severity=LogSeverity.MEDIUM,
            message=f"Vulnerability scanner detected. Probing for: {', '.join(vulns_found)}",
            action="DETECT",
            mitre_tactic="Reconnaissance",
            mitre_technique="T1595"
        )
        
        web.add_risk(12, "Vulnerability scanning")
    
    # ==================== INITIAL ACCESS ====================
    
    def _web_exploit(self) -> None:
        """Exploit web application vulnerability"""
        web = self.network.hosts.get("WEB-SRV-01")
        
        if not web or not self.attacker:
            return
        
        # Check if web has exploitable vulns
        has_vuln = any(v.exploitable and v.severity.value >= 3 for v in web.vulnerabilities)
        
        if has_vuln and not web.compromised:
            # Successful exploit
            self.logs.add(
                source_host=self.attacker.name,
                source_ip=self.attacker.ip,
                dest_host=web.name,
                dest_ip=web.ip,
                category=LogCategory.WEB_APPLICATION,
                severity=LogSeverity.CRITICAL,
                message="Remote code execution vulnerability exploited - web shell uploaded",
                action="ALERT",
                port=443,
                mitre_tactic="Initial Access",
                mitre_technique="T1190"
            )
            
            web.add_risk(35, "RCE exploit successful")
            web.compromised = True
            self.current_pivot_host = web.name
            self.exploit_used = True
            
        else:
            # Failed or blocked
            self.logs.add(
                source_host=self.attacker.name,
                source_ip=self.attacker.ip,
                dest_host=web.name,
                dest_ip=web.ip,
                category=LogCategory.WEB_APPLICATION,
                severity=LogSeverity.HIGH,
                message="Exploit attempt blocked by WAF - CVE-2023-1234",
                action="BLOCK",
                port=443
            )
            web.add_risk(10, "Blocked exploit attempt")
    
    def _brute_force_attack(self) -> None:
        """Credential brute forcing (MITRE: T1110)"""
        web = self.network.hosts.get("WEB-SRV-01")
        
        if not web or not self.attacker:
            return
        
        attempts = random.randint(50, 200)
        weak_auth = "WEAK_AUTH" in web.tags
        
        if weak_auth and not self.credentials_obtained:
            # Success
            self.logs.add(
                source_host=self.attacker.name,
                source_ip=self.attacker.ip,
                dest_host=web.name,
                dest_ip=web.ip,
                category=LogCategory.AUTHENTICATION,
                severity=LogSeverity.CRITICAL,
                message=f"Brute force successful after {attempts} attempts - admin credentials compromised",
                action="ALERT",
                mitre_tactic="Credential Access",
                mitre_technique="T1110"
            )
            
            web.add_risk(30, "Credentials compromised")
            self.credentials_obtained = True
            
            if not web.compromised:
                web.compromised = True
                self.current_pivot_host = web.name
            
        else:
            # Detected/blocked
            self.logs.add(
                source_host=self.attacker.name,
                source_ip=self.attacker.ip,
                dest_host=web.name,
                dest_ip=web.ip,
                category=LogCategory.AUTHENTICATION,
                severity=LogSeverity.HIGH,
                message=LogGenerator.brute_force_attempt(attempts),
                action="BLOCK"
            )
            web.add_risk(12, "Brute force detected")
    
    def _sql_injection(self) -> None:
        """SQL injection attack (MITRE: T1190)"""
        web = self.network.hosts.get("WEB-SRV-01")
        db = self.network.hosts.get("DB-SRV-01")
        
        if not web or not db or not self.attacker:
            return
        
        has_sqli = "VULN_SQLI" in web.tags
        
        if has_sqli:
            # Successful SQLi
            payload = "' OR '1'='1' UNION SELECT username,password FROM users--"
            
            self.logs.add(
                source_host=self.attacker.name,
                source_ip=self.attacker.ip,
                dest_host=web.name,
                dest_ip=web.ip,
                category=LogCategory.WEB_APPLICATION,
                severity=LogSeverity.CRITICAL,
                message=LogGenerator.sql_injection(payload),
                action="ALERT",
                port=443,
                mitre_tactic="Initial Access",
                mitre_technique="T1190"
            )
            
            self.logs.add(
                source_host=web.name,
                source_ip=web.ip,
                dest_host=db.name,
                dest_ip=db.ip,
                category=LogCategory.DATABASE,
                severity=LogSeverity.CRITICAL,
                message="Database dump detected: users table (5000 records exfiltrated)",
                action="ALERT",
                port=3306
            )
            
            web.add_risk(25, "SQL injection")
            db.add_risk(30, "Data breach via SQLi")
            db.data_exfiltrated = True
            
        else:
            # Blocked by WAF
            self.logs.add(
                source_host=self.attacker.name,
                source_ip=self.attacker.ip,
                dest_host=web.name,
                dest_ip=web.ip,
                category=LogCategory.WEB_APPLICATION,
                severity=LogSeverity.MEDIUM,
                message="SQL injection attempt blocked by input validation",
                action="BLOCK",
                port=443
            )
            web.add_risk(8, "Blocked SQLi attempt")
    
    # ==================== LATERAL MOVEMENT ====================
    
    def _lateral_movement(self) -> None:
        """Move from DMZ to internal network (MITRE: T1021)"""
        if not self.current_pivot_host:
            return
        
        pivot = self.network.hosts.get(self.current_pivot_host)
        file_srv = self.network.hosts.get("FILE-SRV-01")
        
        if not pivot or not file_srv or file_srv.compromised:
            return
        
        # Attempt lateral movement
        self.logs.add(
            source_host=pivot.name,
            source_ip=pivot.ip,
            dest_host=file_srv.name,
            dest_ip=file_srv.ip,
            category=LogCategory.ENDPOINT,
            severity=LogSeverity.HIGH,
            message=LogGenerator.lateral_movement("SMB exploitation (EternalBlue)"),
            action="ALERT",
            port=445,
            mitre_tactic="Lateral Movement",
            mitre_technique="T1021.002"
        )
        
        if self.credentials_obtained:
            file_srv.compromised = True
            file_srv.add_risk(35, "Lateral movement successful")
            self.current_pivot_host = file_srv.name
        else:
            file_srv.add_risk(15, "Lateral movement attempted")
    
    def _privilege_escalation(self) -> None:
        """Escalate privileges on compromised host (MITRE: T1068)"""
        if not self.current_pivot_host:
            return
        
        pivot = self.network.hosts.get(self.current_pivot_host)
        
        if not pivot:
            return
        
        self.logs.add(
            source_host=pivot.name,
            source_ip=pivot.ip,
            dest_host=pivot.name,
            dest_ip=pivot.ip,
            category=LogCategory.ENDPOINT,
            severity=LogSeverity.HIGH,
            message="Privilege escalation detected: Local kernel exploit used to gain SYSTEM/root",
            action="ALERT",
            mitre_tactic="Privilege Escalation",
            mitre_technique="T1068"
        )
        
        pivot.add_risk(20, "Privilege escalation")
        pivot.persistence_established = True
    
    # ==================== IMPACT ====================
    
    def _data_exfiltration(self) -> None:
        """Exfiltrate sensitive data (MITRE: T1048)"""
        db = self.network.hosts.get("DB-SRV-01")
        
        if not db or not self.attacker:
            return
        
        if db.compromised or db.risk_score > 50:
            bytes_transferred = random.randint(500, 5000) * 1024 * 1024  # MB
            
            self.logs.add(
                source_host=db.name,
                source_ip=db.ip,
                dest_host=self.attacker.name,
                dest_ip=self.attacker.ip,
                category=LogCategory.DATA_LOSS,
                severity=LogSeverity.CRITICAL,
                message=LogGenerator.data_exfiltration(bytes_transferred),
                action="ALERT",
                mitre_tactic="Exfiltration",
                mitre_technique="T1048"
            )
            
            db.data_exfiltrated = True
            db.add_risk(25, "Data exfiltration")
    
    def _ransomware_attack(self) -> None:
        """Deploy ransomware (MITRE: T1486)"""
        file_srv = self.network.hosts.get("FILE-SRV-01")
        
        if not file_srv:
            return
        
        if file_srv.compromised:
            hash_val = "a3b2c1d4e5f6g7h8i9j0k1l2m3n4o5p6"
            
            self.logs.add(
                source_host=file_srv.name,
                source_ip=file_srv.ip,
                dest_host=file_srv.name,
                dest_ip=file_srv.ip,
                category=LogCategory.MALWARE,
                severity=LogSeverity.CRITICAL,
                message=LogGenerator.malware_detected(hash_val) + " (Ransomware: LockBit 3.0)",
                action="ALERT",
                mitre_tactic="Impact",
                mitre_technique="T1486"
            )
            
            self.logs.add(
                source_host=file_srv.name,
                source_ip=file_srv.ip,
                dest_host=file_srv.name,
                dest_ip=file_srv.ip,
                category=LogCategory.MALWARE,
                severity=LogSeverity.CRITICAL,
                message="Mass file encryption detected: 12,456 files encrypted (.locked extension)",
                action="ALERT"
            )
            
            file_srv.add_risk(40, "Ransomware deployed")