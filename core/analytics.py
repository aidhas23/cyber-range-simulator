"""
Real-Time Threat Analytics and Risk Scoring
Provides SOC-level insights into attack progression and network security posture
"""

from dataclasses import dataclass
from typing import List, Dict, Tuple
from collections import defaultdict
from core.network import Network, Host, Zone
from core.logs import LogStore, LogSeverity, LogCategory


@dataclass
class ThreatMetrics:
    """Comprehensive threat intelligence metrics"""
    network_risk_score: float  # 0-100
    total_incidents: int
    critical_incidents: int
    compromised_hosts: int
    attack_vectors_used: int
    
    # Kill chain progression
    reconnaissance_detected: bool
    initial_access_achieved: bool
    lateral_movement_detected: bool
    data_exfiltration_detected: bool
    
    # Zone security
    dmz_breach: bool
    internal_breach: bool
    secure_zone_breach: bool
    
    # Top risks
    highest_risk_host: str
    highest_risk_score: int
    most_targeted_host: str
    attack_count: int


@dataclass
class AttackPath:
    """Represents a complete attack path through the network"""
    entry_point: str
    compromised_hosts: List[str]
    target: str
    success: bool
    steps: List[str]
    severity: str


class ThreatAnalytics:
    """Advanced threat analysis engine"""
    
    def __init__(self, network: Network, logs: LogStore):
        self.network = network
        self.logs = logs
    
    def generate_metrics(self) -> ThreatMetrics:
        """Calculate comprehensive threat metrics"""
        
        # Basic counts
        compromised = self.network.get_compromised_hosts()
        critical_logs = self.logs.get_by_severity(LogSeverity.CRITICAL)
        
        # Detect kill chain phases
        all_logs = self.logs.events
        reconnaissance = any(
            e.category == LogCategory.INTRUSION_DETECTION and "scan" in e.message.lower()
            for e in all_logs
        )
        
        initial_access = any(h.compromised for h in self.network.hosts.values())
        
        lateral_movement = any(
            "lateral" in e.message.lower() or "privilege escalation" in e.message.lower()
            for e in all_logs
        )
        
        data_exfil = any(
            e.category == LogCategory.DATA_LOSS or h.data_exfiltrated
            for e in all_logs
            for h in self.network.hosts.values()
        )
        
        # Zone breaches
        dmz_hosts = self.network.get_hosts_by_zone(Zone.DMZ)
        internal_hosts = self.network.get_hosts_by_zone(Zone.INTERNAL)
        secure_hosts = self.network.get_hosts_by_zone(Zone.SECURE)
        
        dmz_breach = any(h.compromised for h in dmz_hosts)
        internal_breach = any(h.compromised for h in internal_hosts)
        secure_breach = any(h.compromised for h in secure_hosts)
        
        # Find highest risk host
        all_hosts = list(self.network.hosts.values())
        highest_risk = max(all_hosts, key=lambda h: h.risk_score, default=None)
        
        # Find most targeted host
        target_counts = defaultdict(int)
        for event in all_logs:
            target_counts[event.dest_host] += 1
        
        most_targeted = max(target_counts.items(), key=lambda x: x[1], default=("N/A", 0))
        
        # Count unique attack vectors
        attack_vectors = set()
        for event in all_logs:
            if event.mitre_technique:
                attack_vectors.add(event.mitre_technique)
        
        return ThreatMetrics(
            network_risk_score=self.network.calculate_network_risk(),
            total_incidents=len(all_logs),
            critical_incidents=len(critical_logs),
            compromised_hosts=len(compromised),
            attack_vectors_used=len(attack_vectors),
            reconnaissance_detected=reconnaissance,
            initial_access_achieved=initial_access,
            lateral_movement_detected=lateral_movement,
            data_exfiltration_detected=data_exfil,
            dmz_breach=dmz_breach,
            internal_breach=internal_breach,
            secure_zone_breach=secure_breach,
            highest_risk_host=highest_risk.name if highest_risk else "N/A",
            highest_risk_score=highest_risk.risk_score if highest_risk else 0,
            most_targeted_host=most_targeted[0],
            attack_count=most_targeted[1]
        )
    
    def identify_attack_paths(self) -> List[AttackPath]:
        """Reconstruct successful attack paths"""
        paths = []
        
        attacker_logs = [e for e in self.logs.events if "ATTACKER" in e.source_host]
        
        if not attacker_logs:
            return paths
        
        # Group by target
        by_target = defaultdict(list)
        for log in attacker_logs:
            by_target[log.dest_host].append(log)
        
        # Build paths
        for target, events in by_target.items():
            target_host = self.network.hosts.get(target)
            if not target_host:
                continue
            
            steps = [e.message for e in events]
            success = target_host.compromised
            
            # Determine severity
            if target_host.criticality == "CRITICAL" and success:
                severity = "CRITICAL"
            elif success:
                severity = "HIGH"
            else:
                severity = "MEDIUM"
            
            path = AttackPath(
                entry_point="ATTACKER",
                compromised_hosts=[h.name for h in self.network.get_compromised_hosts()],
                target=target,
                success=success,
                steps=steps,
                severity=severity
            )
            paths.append(path)
        
        return sorted(paths, key=lambda p: (p.success, len(p.steps)), reverse=True)
    
    def generate_incident_timeline(self) -> List[Tuple[str, str, str]]:
        """Create a timeline of key security events"""
        timeline = []
        
        critical_events = (
            self.logs.get_by_severity(LogSeverity.CRITICAL) +
            self.logs.get_by_severity(LogSeverity.HIGH)
        )
        
        for event in critical_events:
            timestamp = event.timestamp.strftime("%H:%M:%S")
            description = f"{event.source_host} → {event.dest_host}: {event.message}"
            severity = event.severity.value
            
            timeline.append((timestamp, description, severity))
        
        return timeline
    
    def calculate_zone_security_scores(self) -> Dict[str, float]:
        """Calculate security score per network zone (0-100)"""
        scores = {}
        
        for zone in Zone:
            hosts = self.network.get_hosts_by_zone(zone)
            if not hosts:
                scores[zone.value] = 100.0
                continue
            
            # Average risk across zone
            avg_risk = sum(h.risk_score for h in hosts) / len(hosts)
            
            # Penalty for compromised hosts
            compromised_count = sum(1 for h in hosts if h.compromised)
            compromise_penalty = (compromised_count / len(hosts)) * 50
            
            zone_score = max(0, 100 - avg_risk - compromise_penalty)
            scores[zone.value] = round(zone_score, 1)
        
        return scores
    
    def get_remediation_recommendations(self) -> List[str]:
        """Generate actionable security recommendations"""
        recommendations = []
        
        # Check for critical compromises
        compromised = self.network.get_compromised_hosts()
        critical_compromised = [h for h in compromised if h.criticality == "CRITICAL"]
        
        if critical_compromised:
            for host in critical_compromised:
                recommendations.append(
                    f" URGENT: Isolate {host.name} - Critical system compromised"
                )
        
        # Check for vulnerable systems
        for host in self.network.hosts.values():
            critical_vulns = host.get_critical_vulns()
            if critical_vulns and not host.compromised:
                cve_list = ", ".join(v.cve_id for v in critical_vulns[:2])
                recommendations.append(
                    f" Patch {host.name} - Critical vulnerabilities: {cve_list}"
                )
        
        # Check for unencrypted connections
        unencrypted = [c for c in self.network.connections if not c.encrypted and c.allowed]
        if len(unencrypted) > 2:
            recommendations.append(
                f" Enable encryption for {len(unencrypted)} unencrypted connections"
            )
        
        # Check attack surface
        high_surface_hosts = [h for h in self.network.hosts.values() if h.attack_surface > 50]
        if high_surface_hosts:
            recommendations.append(
                f" Reduce attack surface on {len(high_surface_hosts)} hosts - disable unnecessary services"
            )
        
        # Default recommendation
        if not recommendations:
            recommendations.append(" No critical issues detected - Continue monitoring")
        
        return recommendations[:5]  # Top 5 recommendations