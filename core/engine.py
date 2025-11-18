"""
Multi-Phase Cyber Attack Simulation Engine
Orchestrates realistic attack scenarios with proper timing and progression
"""

from dataclasses import dataclass
from typing import Dict, Any
from core.network import Network
from core.logs import LogStore
from core.attacks import AttackSimulator
from core.analytics import ThreatAnalytics, ThreatMetrics


@dataclass
class SimulationConfig:
    """Configuration for simulation runs"""
    total_steps: int = 50
    attack_intensity: float = 0.7  # 0.0 = benign only, 1.0 = continuous attacks
    enable_advanced_attacks: bool = True
    target_compromise_rate: float = 0.3  # Target 30% host compromise
    

class SimulationEngine:
    """
    Orchestrates comprehensive cyber range simulations
    
    Features:
    - Multi-phase attack progression
    - Realistic timing and pacing
    - Comprehensive logging
    - Threat analytics
    """
    
    def __init__(self, config: SimulationConfig = None):
        self.config = config or SimulationConfig()
        
        # Initialize components
        self.network: Network = Network.create_enterprise_network()
        self.logs = LogStore()
        self.attacker = AttackSimulator(self.network, self.logs)
        self.analytics = ThreatAnalytics(self.network, self.logs)
        
        # Simulation state
        self.current_step = 0
        self.phase = "reconnaissance"  # reconnaissance, exploitation, post-exploitation
    
    def run(self) -> Dict[str, Any]:
        """
        Execute full simulation and return results
        
        Returns:
            Dictionary containing network state, metrics, and analytics
        """
        
        print(f" Starting Cyber Range Simulation ({self.config.total_steps} steps)")
        print(f" Attack Intensity: {self.config.attack_intensity * 100:.0f}%")
        print("-" * 60)
        
        # Simulation loop
        for step in range(self.config.total_steps):
            self.current_step = step
            self._update_phase()
            self.attacker.execute_random_action()
            
            # Progress indicator
            if (step + 1) % 10 == 0:
                compromised = len(self.network.get_compromised_hosts())
                print(f"Step {step + 1}/{self.config.total_steps} | "
                      f"Phase: {self.phase} | "
                      f"Compromised: {compromised} hosts")
        
        # Generate analytics
        metrics = self.analytics.generate_metrics()
        attack_paths = self.analytics.identify_attack_paths()
        timeline = self.analytics.generate_incident_timeline()
        zone_scores = self.analytics.calculate_zone_security_scores()
        recommendations = self.analytics.get_remediation_recommendations()
        
        # Save logs
        self.logs.save("simulation_logs.txt")
        self.logs.save_json("simulation_logs.json")
        
        print("-" * 60)
        print(" Simulation Complete")
        print(f"   Total Events: {len(self.logs.events)}")
        print(f"   Critical Alerts: {metrics.critical_incidents}")
        print(f"   Compromised Hosts: {metrics.compromised_hosts}")
        print(f"   Network Risk Score: {metrics.network_risk_score:.1f}/100")
        print(f"   Logs saved: simulation_logs.txt, simulation_logs.json")
        
        return {
            "network": self.network,
            "logs": self.logs,
            "metrics": metrics,
            "attack_paths": attack_paths,
            "timeline": timeline,
            "zone_scores": zone_scores,
            "recommendations": recommendations,
            "config": self.config
        }
    
    def _update_phase(self) -> None:
        """Update attack phase based on progression"""
        progress = self.current_step / self.config.total_steps
        
        if progress < 0.3:
            self.phase = "reconnaissance"
        elif progress < 0.7:
            self.phase = "exploitation"
        else:
            self.phase = "post-exploitation"
    
    def get_current_state(self) -> Dict[str, Any]:
        """Get current simulation state (useful for real-time monitoring)"""
        return {
            "step": self.current_step,
            "phase": self.phase,
            "network_risk": self.network.calculate_network_risk(),
            "compromised_count": len(self.network.get_compromised_hosts()),
            "total_events": len(self.logs.events)
        }