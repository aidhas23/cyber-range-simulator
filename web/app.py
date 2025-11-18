"""
Flask Dashboard for Cyber Range Simulator
Real-time threat monitoring and attack visualization
"""

from pathlib import Path
from flask import Flask, render_template, jsonify
from core.engine import SimulationEngine, SimulationConfig
from ui.graph import render_graph

# Project paths
BASE_DIR = Path(__file__).resolve().parents[1]

# Initialize Flask
app = Flask(
    __name__,
    template_folder=str(BASE_DIR / "web" / "templates"),
    static_folder=str(BASE_DIR / "web" / "static")
)

# Global simulation state (cached)
_simulation_cache = None


def run_simulation(force_new: bool = False):
    """
    Run simulation and cache results
    
    Args:
        force_new: Force a new simulation even if cached
    
    Returns:
        dict: Simulation results including network, metrics, analytics
    """
    global _simulation_cache
    
    if _simulation_cache is None or force_new:
        print("🔄 Running new simulation...")
        
        # Configure simulation
        config = SimulationConfig(
            total_steps=45,
            attack_intensity=0.75,
            enable_advanced_attacks=True
        )
        
        # Run simulation
        engine = SimulationEngine(config)
        results = engine.run()
        
        # Generate network graph
        graph_path = BASE_DIR / "web" / "static" / "graph.html"
        render_graph(results["network"], graph_path, physics=True)
        
        _simulation_cache = results
        print(" Simulation cached")
    
    return _simulation_cache


def load_logs():
    """Load simulation logs from file"""
    log_file = BASE_DIR / "simulation_logs.txt"
    
    if not log_file.exists():
        return []
    
    with log_file.open("r", encoding="utf-8") as f:
        lines = f.readlines()
    
    # Filter out header/summary lines and reverse for newest first
    event_lines = [
        line.strip() for line in lines 
        if line.strip() and not line.startswith("=") and 
        "SECURITY EVENT LOG" not in line and "Generated:" not in line and
        "Total Events:" not in line and "SUMMARY" not in line and
        "Critical Alerts:" not in line and "Duration:" not in line
    ]
    
    return list(reversed(event_lines))


@app.route("/")
def dashboard():
    """Main dashboard view"""
    results = run_simulation()
    logs = load_logs()
    
    network = results["network"]
    metrics = results["metrics"]
    zone_scores = results["zone_scores"]
    recommendations = results["recommendations"]
    timeline = results["timeline"]
    
    # Get all hosts sorted by risk
    hosts = sorted(network.hosts.values(), key=lambda h: h.risk_score, reverse=True)
    
    # Get compromised hosts
    compromised = network.get_compromised_hosts()
    
    # Get critical hosts
    critical_hosts = network.get_critical_hosts()
    
    # Calculate statistics
    stats = {
        "total_hosts": len(network.hosts),
        "compromised_hosts": len(compromised),
        "critical_hosts": len(critical_hosts),
        "network_risk": round(metrics.network_risk_score, 1),
        "total_events": metrics.total_incidents,
        "critical_alerts": metrics.critical_incidents,
        "attack_vectors": metrics.attack_vectors_used
    }
    
    return render_template(
        "dashboard.html",
        hosts=hosts,
        compromised=compromised,
        metrics=metrics,
        zone_scores=zone_scores,
        recommendations=recommendations,
        timeline=timeline[:15],  # Show last 15 events
        stats=stats,
        logs=logs[:100]  # Show last 100 log lines
    )


@app.route("/api/metrics")
def api_metrics():
    """API endpoint for metrics (for future real-time updates)"""
    results = run_simulation()
    metrics = results["metrics"]
    
    return jsonify({
        "network_risk": metrics.network_risk_score,
        "compromised_hosts": metrics.compromised_hosts,
        "critical_incidents": metrics.critical_incidents,
        "attack_vectors": metrics.attack_vectors_used,
        "kill_chain": {
            "reconnaissance": metrics.reconnaissance_detected,
            "initial_access": metrics.initial_access_achieved,
            "lateral_movement": metrics.lateral_movement_detected,
            "data_exfiltration": metrics.data_exfiltration_detected
        }
    })


@app.route("/api/refresh")
def api_refresh():
    """Force a new simulation"""
    run_simulation(force_new=True)
    return jsonify({"status": "success", "message": "Simulation refreshed"})


@app.route("/health")
def health():
    """Health check endpoint"""
    return jsonify({"status": "healthy", "service": "cyber-range-simulator"})


if __name__ == "__main__":
    print("=" * 60)
    print("🎯 CYBER RANGE SIMULATOR - SOC DASHBOARD")
    print("=" * 60)
    print("Starting Flask server...")
    print("Dashboard: http://127.0.0.1:5000")
    print("Press CTRL+C to stop")
    print("=" * 60)
    
    app.run(debug=True, host="127.0.0.1", port=5000)