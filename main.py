"""
Cyber Range Simulator - Command Line Interface
Run simulations and generate reports without the web dashboard
"""

from pathlib import Path
from core.engine import SimulationEngine, SimulationConfig
from ui.graph import render_graph


def print_banner():
    """Print ASCII art banner"""
    banner = """
╔═══════════════════════════════════════════════════════════╗
║                                                           ║
║     🛡️  CYBER RANGE SIMULATOR  🛡️                       ║
║                                                           ║
║     Advanced Threat Simulation Engine                    ║
║     Enterprise Network Security Testing                  ║
║                                                           ║
╚═══════════════════════════════════════════════════════════╝
    """
    print(banner)


def print_summary(results):
    """Print detailed simulation summary"""
    metrics = results["metrics"]
    network = results["network"]
    recommendations = results["recommendations"]
    
    print("\n" + "=" * 60)
    print("📊 SIMULATION SUMMARY")
    print("=" * 60)
    
    # Network Overview
    print(f"\n🌐 Network Overview:")
    print(f"   Total Hosts: {len(network.hosts)}")
    print(f"   Compromised: {metrics.compromised_hosts}")
    print(f"   Network Risk Score: {metrics.network_risk_score:.1f}/100")
    
    # Threat Metrics
    print(f"\n⚠️ Threat Metrics:")
    print(f"   Total Events: {metrics.total_incidents}")
    print(f"   Critical Alerts: {metrics.critical_incidents}")
    print(f"   Attack Vectors: {metrics.attack_vectors_used}")
    
    # Kill Chain Status
    print(f"\n⚔️ MITRE ATT&CK Kill Chain:")
    print(f"   [{'✓' if metrics.reconnaissance_detected else ' '}] Reconnaissance")
    print(f"   [{'✓' if metrics.initial_access_achieved else ' '}] Initial Access")
    print(f"   [{'✓' if metrics.lateral_movement_detected else ' '}] Lateral Movement")
    print(f"   [{'✓' if metrics.data_exfiltration_detected else ' '}] Data Exfiltration")
    
    # Zone Breaches
    print(f"\n🏢 Zone Security:")
    print(f"   DMZ Breach: {'YES ⚠️' if metrics.dmz_breach else 'NO ✓'}")
    print(f"   Internal Breach: {'YES ⚠️' if metrics.internal_breach else 'NO ✓'}")
    print(f"   Secure Zone Breach: {'YES 🚨' if metrics.secure_zone_breach else 'NO ✓'}")
    
    # Top Risks
    print(f"\n🎯 High-Risk Targets:")
    print(f"   Highest Risk Host: {metrics.highest_risk_host}")
    print(f"   Risk Score: {metrics.highest_risk_score}/100")
    print(f"   Most Targeted: {metrics.most_targeted_host}")
    print(f"   Attack Count: {metrics.attack_count}")
    
    # Recommendations
    print(f"\n💡 Remediation Recommendations:")
    for i, rec in enumerate(recommendations, 1):
        print(f"   {i}. {rec}")
    
    print("\n" + "=" * 60)


def main():
    """Run simulation from command line"""
    print_banner()
    
    # Configuration
    config = SimulationConfig(
        total_steps=50,
        attack_intensity=0.7,
        enable_advanced_attacks=True
    )
    
    # Run simulation
    print("\n🚀 Initializing simulation engine...")
    engine = SimulationEngine(config)
    
    print("⚙️ Running cyber attack simulation...")
    results = engine.run()
    
    # Generate graph
    print("\n📊 Generating network visualization...")
    graph_path = Path("web/static/graph.html")
    render_graph(results["network"], graph_path, physics=True)
    print(f"   Graph saved: {graph_path}")
    
    # Print results
    print_summary(results)
    
    # Output files
    print(f"\n📁 Output Files:")
    print(f"   ✓ simulation_logs.txt (Human-readable SIEM logs)")
    print(f"   ✓ simulation_logs.json (Machine-readable JSON)")
    print(f"   ✓ web/static/graph.html (Interactive network graph)")
    
    print(f"\n💻 To view the full dashboard, run:")
    print(f"   python web/app.py")
    print(f"   Then open: http://127.0.0.1:5000")
    
    print("\n✅ Simulation complete!\n")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n⚠️ Simulation interrupted by user.")
    except Exception as e:
        print(f"\n❌ Error: {e}")
        raise