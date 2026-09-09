"""
TradeDB — Persistent stats backend for MT5 EA
Stores all trade stats so chart reloads never reset counters.
Deploy on Railway: railway up
"""

from flask import Flask, request, jsonify, render_template_string
from flask_cors import CORS
from flask_sqlalchemy import SQLAlchemy
from datetime import datetime, timezone, timedelta
from sqlalchemy import func
import os, hashlib, hmac

app = Flask(__name__)
CORS(app)

# ── Database ──────────────────────────────────────────────────────────────────
DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite:///tradedb.sqlite3")
# Railway gives postgres:// but SQLAlchemy needs postgresql://
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql://", 1)

app.config["SQLALCHEMY_DATABASE_URI"] = DATABASE_URL
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["SQLALCHEMY_ENGINE_OPTIONS"] = {
    "pool_pre_ping": True,
    "pool_recycle": 280,
}

# Optional API key protection  (set env var EA_API_KEY on Railway)
API_KEY = os.environ.get("EA_API_KEY", "")

db = SQLAlchemy(app)


# ── Models ────────────────────────────────────────────────────────────────────
class GlobalStats(db.Model):
    """One row per symbol — holds the running totals."""
    __tablename__ = "global_stats"

    id               = db.Column(db.Integer, primary_key=True)
    symbol           = db.Column(db.String(20), unique=True, nullable=False, index=True)
    signal_id        = db.Column(db.Integer,  default=0)
    total_entries    = db.Column(db.Integer,  default=0)
    tp1_hits         = db.Column(db.Integer,  default=0)
    tp2_hits         = db.Column(db.Integer,  default=0)
    tp3_hits         = db.Column(db.Integer,  default=0)
    sl_hits          = db.Column(db.Integer,  default=0)
    total_wins       = db.Column(db.Integer,  default=0)
    total_losses     = db.Column(db.Integer,  default=0)
    completed_trades = db.Column(db.Integer,  default=0)
    total_earned_pips= db.Column(db.Float,    default=0.0)
    total_lost_pips  = db.Column(db.Float,    default=0.0)
    net_pips         = db.Column(db.Float,    default=0.0)
    win_rate         = db.Column(db.Float,    default=0.0)
    tp1_rate         = db.Column(db.Float,    default=0.0)
    tp2_rate         = db.Column(db.Float,    default=0.0)
    tp3_rate         = db.Column(db.Float,    default=0.0)
    best_day_pips    = db.Column(db.Float,    default=0.0)
    trade_lock       = db.Column(db.Boolean,  default=False)
    # Day / week / month running counters (reset by EA on period rollover,
    # persisted here so a chart reload mid-day doesn't wipe them)
    day_pips         = db.Column(db.Float,    default=0.0)
    week_pips        = db.Column(db.Float,    default=0.0)
    month_pips       = db.Column(db.Float,    default=0.0)
    day_wins         = db.Column(db.Integer,  default=0)
    day_trades       = db.Column(db.Integer,  default=0)
    week_wins        = db.Column(db.Integer,  default=0)
    week_trades      = db.Column(db.Integer,  default=0)
    month_wins       = db.Column(db.Integer,  default=0)
    month_trades     = db.Column(db.Integer,  default=0)
    # Last signal ID that was dispatched to Telegram — prevents re-send on reload
    last_sent_signal_id = db.Column(db.Integer, default=0)
    # Track the calendar date of last day-reset so EA can detect day rollover
    last_day_date    = db.Column(db.String(12), default="")
    last_week_date   = db.Column(db.String(12), default="")
    last_month_date  = db.Column(db.String(12), default="")
    updated_at       = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc),
                                 onupdate=lambda: datetime.now(timezone.utc))

    def to_dict(self):
        return {c.name: getattr(self, c.name) for c in self.__table__.columns}


class TradeLog(db.Model):
    """Individual completed trade records (entry → TP/SL outcome)."""
    __tablename__ = "trade_log"

    id          = db.Column(db.Integer,  primary_key=True)
    signal_id   = db.Column(db.Integer,  index=True)
    symbol      = db.Column(db.String(20), index=True)
    timeframe   = db.Column(db.String(10))
    direction   = db.Column(db.String(5))    # BUY / SELL
    result      = db.Column(db.String(5))    # WIN  / LOSS
    hit_level   = db.Column(db.String(5))    # TP1 / TP2 / TP3 / SL
    entry_price = db.Column(db.Float)
    exit_price  = db.Column(db.Float)
    pips        = db.Column(db.Float)        # positive = won, negative = lost
    day_pips    = db.Column(db.Float,  default=0.0)
    week_pips   = db.Column(db.Float,  default=0.0)
    month_pips  = db.Column(db.Float,  default=0.0)
    day_wins    = db.Column(db.Integer, default=0)
    day_trades  = db.Column(db.Integer, default=0)
    timestamp   = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), index=True)

    def to_dict(self):
        d = {c.name: getattr(self, c.name) for c in self.__table__.columns}
        d["timestamp"] = self.timestamp.isoformat() if self.timestamp else None
        return d


class DailySnapshot(db.Model):
    """End-of-day snapshot for the date-range summary endpoint."""
    __tablename__ = "daily_snapshot"

    id         = db.Column(db.Integer, primary_key=True)
    symbol     = db.Column(db.String(20), index=True)
    date       = db.Column(db.Date, index=True)
    day_wins   = db.Column(db.Integer, default=0)
    day_trades = db.Column(db.Integer, default=0)
    day_pips   = db.Column(db.Float,   default=0.0)

    __table_args__ = (db.UniqueConstraint("symbol", "date"),)

    def to_dict(self):
        d = {c.name: getattr(self, c.name) for c in self.__table__.columns}
        d["date"] = self.date.isoformat() if self.date else None
        return d


# ── Auth helper ───────────────────────────────────────────────────────────────
def check_auth():
    if not API_KEY:
        return True   # no key configured → open access
    key = request.headers.get("X-API-Key", "")
    return hmac.compare_digest(key, API_KEY)


def auth_required(f):
    from functools import wraps
    @wraps(f)
    def decorated(*args, **kwargs):
        if not check_auth():
            return jsonify({"error": "Unauthorized"}), 401
        return f(*args, **kwargs)
    return decorated


# ── Helpers ───────────────────────────────────────────────────────────────────
def parse_date(s, default=None):
    if not s:
        return default
    for fmt in ("%Y.%m.%d", "%Y-%m-%d", "%Y/%m/%d"):
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return default


# ── Routes ────────────────────────────────────────────────────────────────────

@app.route("/", methods=["GET"])
def index():
    """Simple health / stats dashboard."""
    rows = GlobalStats.query.order_by(GlobalStats.symbol).all()
    html = """
    <!doctype html><html><head><title>TradeDB</title>
    <style>
      body{font-family:monospace;background:#0d1117;color:#e6edf3;padding:2rem}
      h1{color:#58a6ff} table{border-collapse:collapse;width:100%}
      th,td{border:1px solid #30363d;padding:8px 14px;text-align:right}
      th{background:#161b22;color:#58a6ff} tr:hover{background:#161b22}
      .green{color:#3fb950} .red{color:#f85149}
    </style></head><body>
    <h1>⚡ TradeDB — MT5 Persistent Stats</h1>
    <p style="color:#8b949e">Live data persisted across MT5 chart reloads.</p>
    {% if rows %}
    <table><tr>
      <th>Symbol</th><th>Signal #</th><th>Entries</th>
      <th>Wins</th><th>Losses</th><th>Win Rate</th>
      <th>Net Pips</th><th>TP1</th><th>TP2</th><th>TP3</th><th>Updated</th>
    </tr>
    {% for r in rows %}
    <tr>
      <td style="text-align:left;color:#f0883e">{{r.symbol}}</td>
      <td>#{{r.signal_id}}</td>
      <td>{{r.total_entries}}</td>
      <td class="green">{{r.total_wins}}</td>
      <td class="red">{{r.total_losses}}</td>
      <td class="{{'green' if r.win_rate>=50 else 'red'}}">{{r.win_rate|round(1)}}%</td>
      <td class="{{'green' if r.net_pips>=0 else 'red'}}">
        {{'+'if r.net_pips>=0 else ''}}{{r.net_pips|round(1)}}
      </td>
      <td>{{r.tp1_hits}}</td><td>{{r.tp2_hits}}</td><td>{{r.tp3_hits}}</td>
      <td style="color:#8b949e">{{r.updated_at.strftime('%Y-%m-%d %H:%M') if r.updated_at else '—'}}</td>
    </tr>{% endfor %}
    </table>
    {% else %}
    <p style="color:#8b949e">No data yet — connect your EA.</p>
    {% endif %}
    </body></html>
    """
    return render_template_string(html, rows=rows)


# ── GET /api/stats?symbol=EURUSD&from=2025.01.01&to=2025.12.31 ───────────────
@app.route("/api/stats", methods=["GET"])
@auth_required
def get_stats():
    symbol    = request.args.get("symbol", "").upper()
    from_date = parse_date(request.args.get("from"))
    to_date   = parse_date(request.args.get("to"))

    if not symbol:
        # return all symbols
        rows = GlobalStats.query.all()
        return jsonify([r.to_dict() for r in rows])

    row = GlobalStats.query.filter_by(symbol=symbol).first()
    if not row:
        return jsonify({"error": "symbol not found", "symbol": symbol}), 404

    data = row.to_dict()

    # If a date range is requested, override the totals with aggregated trade_log data
    if from_date or to_date:
        q = TradeLog.query.filter_by(symbol=symbol)
        if from_date:
            q = q.filter(TradeLog.timestamp >= from_date)
        if to_date:
            end = to_date.replace(hour=23, minute=59, second=59)
            q = q.filter(TradeLog.timestamp <= end)

        trades = q.all()
        wins   = [t for t in trades if t.result == "WIN"]
        losses = [t for t in trades if t.result == "LOSS"]
        tp1h   = len([t for t in wins if t.hit_level == "TP1"])
        tp2h   = len([t for t in wins if t.hit_level == "TP2"])
        tp3h   = len([t for t in wins if t.hit_level == "TP3"])
        total  = len(trades)
        earned = sum(t.pips for t in wins)
        lost   = sum(abs(t.pips) for t in losses)
        net    = earned - lost
        wr     = (len(wins) / total * 100) if total > 0 else 0.0

        data.update({
            "date_range_active": True,
            "from":       from_date.strftime("%Y-%m-%d") if from_date else None,
            "to":         to_date.strftime("%Y-%m-%d")   if to_date   else None,
            "total_entries":     total,
            "tp1_hits":          tp1h,
            "tp2_hits":          tp2h,
            "tp3_hits":          tp3h,
            "sl_hits":           len(losses),
            "total_wins":        len(wins),
            "total_losses":      len(losses),
            "completed_trades":  total,
            "total_earned_pips": round(earned, 1),
            "total_lost_pips":   round(lost, 1),
            "net_pips":          round(net, 1),
            "win_rate":          round(wr, 2),
            "tp1_rate": round(tp1h / total * 100, 2) if total > 0 else 0,
            "tp2_rate": round(tp2h / total * 100, 2) if total > 0 else 0,
            "tp3_rate": round(tp3h / total * 100, 2) if total > 0 else 0,
        })
    else:
        data["date_range_active"] = False

    return jsonify(data)


# ── POST /api/stats ───────────────────────────────────────────────────────────
@app.route("/api/stats", methods=["POST"])
@auth_required
def post_stats():
    """Upsert global running stats from the EA on every TP/SL hit."""
    d = request.get_json(force=True)
    if not d:
        return jsonify({"error": "No JSON body"}), 400

    symbol = d.get("symbol", "").upper()
    if not symbol:
        return jsonify({"error": "symbol required"}), 400

    row = GlobalStats.query.filter_by(symbol=symbol).first()
    if not row:
        row = GlobalStats(symbol=symbol)
        db.session.add(row)

    fields = [
        "signal_id","total_entries","tp1_hits","tp2_hits","tp3_hits","sl_hits",
        "total_wins","total_losses","completed_trades",
        "total_earned_pips","total_lost_pips","net_pips",
        "win_rate","tp1_rate","tp2_rate","tp3_rate","best_day_pips","trade_lock",
        "day_pips","week_pips","month_pips",
        "day_wins","day_trades","week_wins","week_trades","month_wins","month_trades",
        "last_sent_signal_id","last_day_date","last_week_date","last_month_date"
    ]
    for f in fields:
        if f in d:
            setattr(row, f, d[f])

    row.updated_at = datetime.now(timezone.utc)
    db.session.commit()
    return jsonify({"ok": True, "symbol": symbol, "signal_id": row.signal_id})


# ── POST /api/trade ───────────────────────────────────────────────────────────
@app.route("/api/trade", methods=["POST"])
@auth_required
def log_trade():
    """Log one completed trade (called alongside SendTelegramTradeResult)."""
    d = request.get_json(force=True)
    if not d:
        return jsonify({"error": "No JSON body"}), 400

    # Parse timestamp from EA (format: "2025.01.15 14:32")
    ts_str = d.get("timestamp")
    ts = datetime.now(timezone.utc)
    if ts_str:
        for fmt in ("%Y.%m.%d %H:%M", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
            try:
                ts = datetime.strptime(ts_str, fmt).replace(tzinfo=timezone.utc)
                break
            except ValueError:
                continue

    trade = TradeLog(
        signal_id   = d.get("signal_id", 0),
        symbol      = d.get("symbol", "").upper(),
        timeframe   = d.get("timeframe", ""),
        direction   = d.get("direction", ""),
        result      = d.get("result", ""),
        hit_level   = d.get("hit_level", ""),
        entry_price = d.get("entry_price", 0),
        exit_price  = d.get("exit_price", 0),
        pips        = d.get("pips", 0),
        day_pips    = d.get("day_pips", 0),
        week_pips   = d.get("week_pips", 0),
        month_pips  = d.get("month_pips", 0),
        day_wins    = d.get("day_wins", 0),
        day_trades  = d.get("day_trades", 0),
        timestamp   = ts,
    )
    db.session.add(trade)

    # Also upsert daily snapshot
    today = ts.date()
    snap = DailySnapshot.query.filter_by(symbol=trade.symbol, date=today).first()
    if not snap:
        snap = DailySnapshot(symbol=trade.symbol, date=today)
        db.session.add(snap)
    snap.day_wins   = d.get("day_wins",   snap.day_wins)
    snap.day_trades = d.get("day_trades", snap.day_trades)
    snap.day_pips   = d.get("day_pips",   snap.day_pips)

    db.session.commit()
    return jsonify({"ok": True, "trade_id": trade.id})


# ── GET /api/trades?symbol=EURUSD&from=2025.01.01&to=2025.12.31 ──────────────
@app.route("/api/trades", methods=["GET"])
@auth_required
def get_trades():
    symbol    = request.args.get("symbol", "").upper()
    from_date = parse_date(request.args.get("from"))
    to_date   = parse_date(request.args.get("to"))
    limit     = min(int(request.args.get("limit", 500)), 2000)

    q = TradeLog.query
    if symbol:
        q = q.filter_by(symbol=symbol)
    if from_date:
        q = q.filter(TradeLog.timestamp >= from_date)
    if to_date:
        end = to_date.replace(hour=23, minute=59, second=59)
        q = q.filter(TradeLog.timestamp <= end)

    trades = q.order_by(TradeLog.timestamp.desc()).limit(limit).all()
    return jsonify([t.to_dict() for t in trades])


# ── GET /api/summary?symbol=EURUSD&from=...&to=... ────────────────────────────
@app.route("/api/summary", methods=["GET"])
@auth_required
def get_summary():
    """Daily breakdown — used for date-range panel display in EA."""
    symbol    = request.args.get("symbol", "").upper()
    from_date = parse_date(request.args.get("from"))
    to_date   = parse_date(request.args.get("to"))

    q = DailySnapshot.query
    if symbol:
        q = q.filter_by(symbol=symbol)
    if from_date:
        q = q.filter(DailySnapshot.date >= from_date.date())
    if to_date:
        q = q.filter(DailySnapshot.date <= to_date.date())

    snaps = q.order_by(DailySnapshot.date.desc()).all()
    return jsonify([s.to_dict() for s in snaps])


# ── DELETE /api/reset?symbol=EURUSD ──────────────────────────────────────────
@app.route("/api/reset", methods=["DELETE"])
@auth_required
def reset_stats():
    symbol = request.args.get("symbol", "").upper()
    if not symbol:
        return jsonify({"error": "symbol required"}), 400

    GlobalStats.query.filter_by(symbol=symbol).delete()
    db.session.commit()
    return jsonify({"ok": True, "reset": symbol})


# ── PATCH /api/reset-winrate?symbol=EURUSD ────────────────────────────────────
@app.route("/api/reset-winrate", methods=["PATCH"])
@auth_required
def reset_winrate():
    """Reset ONLY win_rate to 0.0. All counters stay as-is."""
    symbol = request.args.get("symbol", "").upper()
    if not symbol:
        return jsonify({"error": "symbol required"}), 400

    row = GlobalStats.query.filter_by(symbol=symbol).first()
    if not row:
        return jsonify({"error": "symbol not found"}), 404

    old_win_rate = row.win_rate
    row.win_rate = 0.0
    row.updated_at = datetime.now(timezone.utc)
    db.session.commit()

    return jsonify({
        "ok": True,
        "symbol": symbol,
        "win_rate": 0.0,
        "was": old_win_rate,
        "note": "Counters (total_wins, completed_trades, etc.) unchanged."
    })


# ── GET /api/ping ─────────────────────────────────────────────────────────────
@app.route("/api/ping", methods=["GET"])
def ping():
    return jsonify({"status": "ok", "timestamp": datetime.now(timezone.utc).isoformat()})


# ── Startup ───────────────────────────────────────────────────────────────────
with app.app_context():
    try:
        db.create_all()
        print("✅ Database tables ready")
    except Exception as e:
        print(f"⚠️ DB init warning (tables may already exist): {e}")
        db.session.rollback()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
