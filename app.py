# app.py
from flask import Flask, request, jsonify
from flask_cors import CORS
import engine
import alerts

app = Flask(__name__)
CORS(app)

@app.route('/start', methods=['POST'])
def start():
    data      = request.get_json() or {}
    interface = data.get('interface', None)
    pfilter   = data.get('filter', '')
    return jsonify(engine.start_engine(interface=interface, packet_filter=pfilter))

@app.route('/stop', methods=['POST'])
def stop():
    return jsonify(engine.stop_engine())

@app.route('/alerts', methods=['GET'])
def get_alerts():
    limit    = int(request.args.get('limit', 100))
    severity = request.args.get('severity', 'ALL')
    return jsonify(alerts.get_alerts(limit=limit, severity_filter=severity))

@app.route('/stats', methods=['GET'])
def get_stats():
    engine_stats = engine.get_stats()
    alert_stats  = alerts.get_alert_stats()
    return jsonify({**engine_stats, **alert_stats})

@app.route('/rules', methods=['GET'])
def get_rules():
    return jsonify(engine.get_rules())

@app.route('/rules/<int:rule_id>/toggle', methods=['POST'])
def toggle_rule(rule_id):
    return jsonify(engine.toggle_rule(rule_id))

@app.route('/alerts/clear', methods=['POST'])
def clear_alerts():
    return jsonify(alerts.clear_alerts())

@app.route('/interfaces', methods=['GET'])
def interfaces():
    return jsonify({"interfaces": engine.get_interfaces()})

@app.route('/health', methods=['GET'])
def health():
    return jsonify({"status": "ok"})

if __name__ == '__main__':
    print("🛡️  Firewall/IDS running at http://localhost:5000")
    print("⚠️   Run with: sudo python app.py (Mac/Linux) or as Administrator (Windows)")
    app.run(debug=False, port=5000)