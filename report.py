from datetime import datetime


def get_verdict(results: list) -> tuple:
    """
    Determine overall verdict based on how many sources flagged the indicator.
    Returns: (color_hex, verdict_label, summary_text)
    """
    malicious_count = sum(1 for r in results if r.get("malicious", False))

    if malicious_count == 0:
        return "#27ae60", "CLEAN", "No threat indicators found across all queried sources."
    elif malicious_count == 1:
        return "#f39c12", "SUSPICIOUS", "One source flagged this indicator. Treat with caution and investigate further."
    else:
        return "#e74c3c", "MALICIOUS", "Multiple sources confirmed this indicator as associated with malicious activity."


def build_table_rows(results: list) -> str:
    """Build the HTML table rows for each source result."""
    rows = ""
    for r in results:
        if "error" in r:
            rows += f"""
            <tr>
                <td>{r['source']}</td>
                <td style="color:#e74c3c;font-weight:bold">ERROR</td>
                <td style="color:#8b949e;font-size:12px">Could not reach source: {r['error']}</td>
            </tr>"""
            continue

        status = "FLAGGED" if r.get("malicious") else "Clean"
        status_color = "#e74c3c" if r.get("malicious") else "#27ae60"

        # Build the details string — skip internal fields
        skip_keys = {"source", "indicator", "malicious", "error"}
        detail_parts = [
            f"<strong>{k.replace('_', ' ').title()}:</strong> {v}"
            for k, v in r.items()
            if k not in skip_keys
        ]
        details = " &nbsp;|&nbsp; ".join(detail_parts)

        rows += f"""
        <tr>
            <td style="font-weight:bold">{r['source']}</td>
            <td style="color:{status_color};font-weight:bold">{status}</td>
            <td style="font-size:13px;color:#c9d1d9">{details}</td>
        </tr>"""

    return rows


def generate_report(indicator: str, indicator_type: str, results: list) -> str:
    """Generate a complete HTML threat intelligence report."""
    color, verdict, summary = get_verdict(results)
    timestamp = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
    table_rows = build_table_rows(results)

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Threat Intel Report — {indicator}</title>
  <style>
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{
      font-family: 'Segoe UI', Arial, sans-serif;
      background: #0d1117;
      color: #c9d1d9;
      padding: 32px 24px;
    }}
    .container {{ max-width: 960px; margin: 0 auto; }}
    .header {{
      background: #161b22;
      border: 1px solid #30363d;
      border-radius: 8px;
      padding: 28px 32px;
      margin-bottom: 20px;
    }}
    .verdict-badge {{
      display: inline-block;
      background: {color};
      color: white;
      padding: 6px 20px;
      border-radius: 4px;
      font-weight: bold;
      font-size: 15px;
      letter-spacing: 2px;
      margin-bottom: 16px;
    }}
    .indicator-text {{
      font-size: 24px;
      font-weight: bold;
      color: #58a6ff;
      margin-bottom: 6px;
      word-break: break-all;
    }}
    .meta-text {{ color: #8b949e; font-size: 13px; }}
    .summary-box {{
      background: #161b22;
      border-left: 4px solid {color};
      padding: 14px 18px;
      margin-bottom: 20px;
      border-radius: 0 6px 6px 0;
      font-size: 14px;
      line-height: 1.6;
    }}
    .results-table {{
      width: 100%;
      border-collapse: collapse;
      background: #161b22;
      border: 1px solid #30363d;
      border-radius: 8px;
      overflow: hidden;
    }}
    .results-table th {{
      background: #21262d;
      padding: 12px 18px;
      text-align: left;
      font-size: 12px;
      color: #8b949e;
      text-transform: uppercase;
      letter-spacing: 0.8px;
      font-weight: 600;
    }}
    .results-table td {{
      padding: 14px 18px;
      border-top: 1px solid #21262d;
      vertical-align: top;
      line-height: 1.5;
    }}
    .footer {{
      text-align: center;
      color: #484f58;
      font-size: 12px;
      margin-top: 28px;
      padding-top: 16px;
      border-top: 1px solid #21262d;
    }}
  </style>
</head>
<body>
<div class="container">

  <div class="header">
    <div class="verdict-badge">{verdict}</div>
    <div class="indicator-text">{indicator}</div>
    <div class="meta-text">
      Indicator Type: {indicator_type.upper()} &nbsp;&bull;&nbsp; Queried: {timestamp}
    </div>
  </div>

  <div class="summary-box">{summary}</div>

  <table class="results-table">
    <thead>
      <tr>
        <th style="width:20%">Source</th>
        <th style="width:15%">Status</th>
        <th>Details</th>
      </tr>
    </thead>
    <tbody>
      {table_rows}
    </tbody>
  </table>

  <div class="footer">
    Threat Intelligence Aggregator &bull; shankar-bettadapura &bull; {timestamp}
  </div>

</div>
</body>
</html>"""
    return html