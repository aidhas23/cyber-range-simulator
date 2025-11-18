"""
Advanced Network Visualization Engine
Creates interactive attack graphs with security zones and threat indicators
"""

from pathlib import Path
from pyvis.network import Network as VisNet
from core.network import Network, Host, Zone


class GraphVisualizer:
    """Enhanced network graph visualization"""
    
    # Color scheme
    COLORS = {
        "compromised": "#FF1744",      # Bright red
        "critical_risk": "#FF6F00",     # Deep orange
        "medium_risk": "#FFC107",       # Amber
        "low_risk": "#66BB6A",          # Green
        "safe": "#00E676",              # Bright green
        "attacker": "#9C27B0",          # Purple
        "firewall": "#2196F3",          # Blue
        "connection_allowed": "#4CAF50",
        "connection_blocked": "#F44336"
    }
    
    # Zone colors (backgrounds)
    ZONE_COLORS = {
        Zone.INTERNET: "#1A0033",
        Zone.PERIMETER: "#001F3F",
        Zone.DMZ: "#1B3A4B",
        Zone.INTERNAL: "#1B4332",
        Zone.SECURE: "#2D1B3A"
    }
    
    def __init__(self, network: Network):
        self.network = network
    
    def render(self, output_path: Path, physics_enabled: bool = True) -> None:
        """
        Generate interactive HTML visualization
        
        Args:
            output_path: Where to save the HTML file
            physics_enabled: Enable force-directed layout physics
        """
        
        # Initialize PyVis graph with dark theme
        graph = VisNet(
            height="100vh",
            width="100%",
            bgcolor="#0A0E27",
            font_color="#E0E0E0",
            directed=True,
            notebook=False
        )
        
        # Configure physics for better layout
        if physics_enabled:
            graph.set_options("""
            {
                "physics": {
                    "enabled": true,
                    "forceAtlas2Based": {
                        "gravitationalConstant": -50,
                        "centralGravity": 0.01,
                        "springLength": 200,
                        "springConstant": 0.08
                    },
                    "maxVelocity": 50,
                    "solver": "forceAtlas2Based",
                    "timestep": 0.35,
                    "stabilization": {"iterations": 150}
                },
                "interaction": {
                    "hover": true,
                    "tooltipDelay": 100,
                    "navigationButtons": true
                }
            }
            """)
        
        # Add nodes (hosts)
        for host in self.network.hosts.values():
            self._add_host_node(graph, host)
        
        # Add edges (connections)
        for connection in self.network.connections:
            self._add_connection_edge(graph, connection)
        
        # Ensure output directory exists
        output_path.parent.mkdir(parents=True, exist_ok=True)
        
        # Save
        graph.write_html(str(output_path))
    
    def _add_host_node(self, graph: VisNet, host: Host) -> None:
        """Add a host as a graph node with proper styling"""
        
        # Determine node color based on security state
        if host.compromised:
            color = self.COLORS["compromised"]
            size = 35
            border_width = 4
        elif host.risk_score >= 70:
            color = self.COLORS["critical_risk"]
            size = 28
            border_width = 3
        elif host.risk_score >= 40:
            color = self.COLORS["medium_risk"]
            size = 24
            border_width = 2
        elif host.risk_score > 0:
            color = self.COLORS["low_risk"]
            size = 20
            border_width = 2
        else:
            color = self.COLORS["safe"]
            size = 18
            border_width = 1
        
        # Special styling for attacker
        if host.role == "attacker":
            color = self.COLORS["attacker"]
            size = 32
            border_width = 3
        
        # Special styling for firewall
        if host.role == "firewall":
            color = self.COLORS["firewall"]
            border_width = 3
        
        # Determine node shape
        shape_map = {
            "attacker": "star",
            "firewall": "box",
            "web_server": "dot",
            "database": "database",
            "domain_controller": "hexagon",
            "workstation": "ellipse",
            "file_server": "box",
            "mail_gateway": "diamond",
            "ids": "triangle"
        }
        shape = shape_map.get(host.role, "ellipse")
        
        # Build detailed tooltip
        tooltip = self._build_host_tooltip(host)
        
        # Build node label
        label = self._build_host_label(host)
        
        # Add node to graph
        graph.add_node(
            host.name,
            label=label,
            title=tooltip,
            color=color,
            shape=shape,
            size=size,
            borderWidth=border_width,
            borderWidthSelected=border_width + 2,
            font={"size": 14, "color": "#FFFFFF", "face": "monospace"}
        )
    
    def _build_host_label(self, host: Host) -> str:
        """Create multi-line node label"""
        lines = [host.name]
        
        # Add IP
        lines.append(host.ip)
        
        # Add status indicator
        if host.compromised:
            lines.append(" COMPROMISED")
        else:
            lines.append(f"Risk: {host.risk_score}")
        
        return "\n".join(lines)
    
    def _build_host_tooltip(self, host: Host) -> str:
        """Create detailed HTML tooltip"""
        
        # Status badges
        status_badges = []
        if host.compromised:
            status_badges.append('<span style="color:#FF1744"> COMPROMISED</span>')
        if host.persistence_established:
            status_badges.append('<span style="color:#FF6F00"> PERSISTENT ACCESS</span>')
        if host.data_exfiltrated:
            status_badges.append('<span style="color:#F44336"> DATA EXFILTRATED</span>')
        
        # Build HTML tooltip
        parts = [
            f"<b>{host.name}</b><br>",
            f"<b>IP:</b> {host.ip}<br>",
            f"<b>Role:</b> {host.role.replace('_', ' ').title()}<br>",
            f"<b>Zone:</b> {host.zone.value.upper()}<br>",
            f"<b>OS:</b> {host.os}<br>",
            f"<b>Criticality:</b> {host.criticality}<br>",
            f"<b>Risk Score:</b> {host.risk_score}/100<br>",
            f"<b>Attack Surface:</b> {host.attack_surface}<br>",
        ]
        
        # Add status badges
        if status_badges:
            parts.append("<br>" + "<br>".join(status_badges) + "<br>")
        
        # Add services
        if host.services:
            parts.append("<br><b>Services:</b><br>")
            for svc in host.services[:5]:  # Show max 5
                encrypt = "🔒" if svc.encrypted else "🔓"
                parts.append(f"• {svc.name}:{svc.port} {encrypt}<br>")
        
        # Add vulnerabilities
        critical_vulns = host.get_critical_vulns()
        if critical_vulns:
            parts.append("<br><b>Critical Vulnerabilities:</b><br>")
            for vuln in critical_vulns[:3]:  # Show max 3
                parts.append(f"• {vuln.cve_id} (CVSS: {vuln.cvss_score})<br>")
        
        # Add tags
        if host.tags:
            parts.append(f"<br><b>Tags:</b> {', '.join(list(host.tags)[:5])}")
        
        return "".join(parts)
    
    def _add_connection_edge(self, graph: VisNet, connection) -> None:
        """Add network connection as graph edge"""
        
        # Determine edge color and style
        if connection.allowed:
            color = self.COLORS["connection_allowed"]
            dashes = False
            width = 2
        else:
            color = self.COLORS["connection_blocked"]
            dashes = True
            width = 1
        
        # Build edge label
        label = connection.label() if hasattr(connection, 'label') else ""
        
        # Build tooltip
        tooltip_parts = [
            f"<b>{connection.src} → {connection.dst}</b><br>",
            f"<b>Status:</b> {'ALLOWED' if connection.allowed else 'BLOCKED'}<br>",
            f"<b>Protocol:</b> {connection.protocol}<br>"
        ]
        
        if connection.ports:
            tooltip_parts.append(f"<b>Ports:</b> {', '.join(map(str, connection.ports))}<br>")
        
        if connection.rule_name:
            tooltip_parts.append(f"<b>Rule:</b> {connection.rule_name}<br>")
        
        tooltip = "".join(tooltip_parts)
        
        # Add edge
        graph.add_edge(
            connection.src,
            connection.dst,
            color=color,
            width=width,
            dashes=dashes,
            arrows="to",
            title=tooltip,
            label=label
        )


def render_graph(network: Network, output_path: Path, physics: bool = True) -> None:
    """
    Convenience function to render network graph
    
    Args:
        network: Network topology to visualize
        output_path: Where to save HTML file
        physics: Enable physics simulation
    """
    visualizer = GraphVisualizer(network)
    visualizer.render(output_path, physics)