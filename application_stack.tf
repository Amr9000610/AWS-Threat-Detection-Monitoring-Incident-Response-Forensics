
# ============================================================
# OPTIONAL SAMPLE APPLICATION STACK
# Public ALB -> Private EC2 (Amazon Linux 2023 + Nginx)
# Disabled by default to avoid unexpected charges.
# ============================================================

resource "aws_security_group" "alb" {
  count       = var.enable_application_stack ? 1 : 0
  name        = "${var.project_name}-alb-sg"
  description = "Public entry point for the sample application"
  vpc_id      = aws_vpc.main.id

  revoke_rules_on_delete = true

  dynamic "ingress" {
    for_each = var.enable_application_stack ? var.alb_ingress_cidrs : []

    content {
      description = "HTTP from approved client CIDR"
      from_port   = 80
      to_port     = 80
      protocol    = "tcp"
      cidr_blocks = [ingress.value]
    }
  }

  dynamic "ingress" {
    for_each = var.enable_application_stack && var.alb_certificate_arn != "" ? var.alb_ingress_cidrs : []

    content {
      description = "HTTPS from approved client CIDR"
      from_port   = 443
      to_port     = 443
      protocol    = "tcp"
      cidr_blocks = [ingress.value]
    }
  }

  egress {
    description = "Forward traffic and health checks to private application subnets"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = var.private_subnet_cidrs
  }

  tags = {
    Name        = "${var.project_name}-alb-sg"
    Environment = var.environment
    Purpose     = "application-load-balancer"
  }
}

# Dedicated ingress-only SG for the application instances.
resource "aws_security_group" "application_alb_ingress" {
  count       = var.enable_application_stack ? 1 : 0
  name        = "${var.project_name}-application-alb-ingress-sg"
  description = "Allow application HTTP only from the ALB security group"
  vpc_id      = aws_vpc.main.id

  ingress {
    description     = "Application HTTP only from the ALB"
    from_port       = 80
    to_port         = 80
    protocol        = "tcp"
    security_groups = [aws_security_group.alb[0].id]
  }

  egress = []

  tags = {
    Name        = "${var.project_name}-application-alb-ingress-sg"
    Environment = var.environment
    Purpose     = "application-alb-ingress"
  }
}

resource "aws_lb" "application" {
  count              = var.enable_application_stack ? 1 : 0
  name               = substr("${var.project_name}-alb", 0, 32)
  internal           = false
  load_balancer_type = "application"
  security_groups    = [aws_security_group.alb[0].id]
  subnets            = aws_subnet.public[*].id

  enable_deletion_protection = false
  drop_invalid_header_fields = true

  access_logs {
    bucket  = aws_s3_bucket.elb_logs.bucket
    prefix  = var.elb_logs_prefix == "" ? null : var.elb_logs_prefix
    enabled = true
  }

  depends_on = [aws_s3_bucket_policy.elb_logs]

  tags = {
    Name        = "${var.project_name}-alb"
    Environment = var.environment
    Purpose     = "application-entry-point"
  }
}

resource "aws_lb_target_group" "application" {
  count       = var.enable_application_stack ? 1 : 0
  name        = substr("${var.project_name}-app-tg", 0, 32)
  port        = 80
  protocol    = "HTTP"
  target_type = "instance"
  vpc_id      = aws_vpc.main.id

  health_check {
    enabled             = true
    protocol            = "HTTP"
    path                = "/"
    matcher             = "200"
    interval            = 30
    timeout             = 5
    healthy_threshold   = 2
    unhealthy_threshold = 3
  }

  tags = {
    Name        = "${var.project_name}-app-tg"
    Environment = var.environment
  }
}

resource "aws_iam_role" "application" {
  count = var.enable_application_stack ? 1 : 0
  name  = "${var.project_name}-application-ec2-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = {
        Service = "ec2.amazonaws.com"
      }
      Action = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "application_ssm" {
  count      = var.enable_application_stack ? 1 : 0
  role       = aws_iam_role.application[0].name
  policy_arn = "arn:${local.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

# Read-only permissions used by the SOC dashboard API.
resource "aws_iam_role_policy" "application_dashboard_readonly" {
  count = var.enable_application_stack ? 1 : 0
  name  = "${var.project_name}-dashboard-readonly"
  role  = aws_iam_role.application[0].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ReadCloudWatchAlarms"
        Effect   = "Allow"
        Action   = ["cloudwatch:DescribeAlarms"]
        Resource = "*"
      },
      {
        Sid      = "ReadCloudTrailEventsAndInsights"
        Effect   = "Allow"
        Action   = ["cloudtrail:LookupEvents"]
        Resource = "*"
      },
      {
        Sid      = "ReadConfigCompliance"
        Effect   = "Allow"
        Action   = ["config:DescribeComplianceByConfigRule"]
        Resource = "*"
      }
    ]
  })
}

resource "aws_iam_instance_profile" "application" {
  count = var.enable_application_stack ? 1 : 0
  name  = "${var.project_name}-application-profile"
  role  = aws_iam_role.application[0].name
}

resource "aws_instance" "application" {
  count         = var.enable_application_stack ? length(aws_subnet.private) : 0
  ami           = data.aws_ami.week3_al2023.id
  instance_type = var.application_instance_type
  subnet_id     = aws_subnet.private[count.index].id

  vpc_security_group_ids = [
    aws_security_group.application.id,
    aws_security_group.application_alb_ingress[0].id
  ]

  iam_instance_profile        = aws_iam_instance_profile.application[0].name
  associate_public_ip_address = false

  user_data_replace_on_change = true

  user_data_base64 = base64gzip(<<-USERDATA
    #!/bin/bash
    set -euxo pipefail

    dnf install -y nginx python3 python3-pip

    mkdir -p /opt/aws-soc-dashboard/templates

    python3 -m venv /opt/aws-soc-dashboard/venv
    /opt/aws-soc-dashboard/venv/bin/pip install --no-cache-dir flask boto3

    cat > /opt/aws-soc-dashboard/app.py <<'PYAPP'
    from flask import Flask, jsonify, render_template
    import boto3
    import json
    from botocore.exceptions import BotoCoreError, ClientError

    app = Flask(__name__)

    session = boto3.Session(region_name="${var.aws_region}")
    cloudwatch = session.client("cloudwatch")
    cloudtrail = session.client("cloudtrail")
    config = session.client("config")

    @app.get("/")
    def home():
        return render_template("index.html")

    @app.get("/health")
    def health():
        return jsonify({"status": "ok"})

    @app.get("/api/overview")
    def overview():
        result = {
            "alarms": [],
            "events": [],
            "insights": [],
            "compliance": [],
            "errors": [],
            "region": "${var.aws_region}"
        }

        # ----------------------------------------------------
        # 1. CloudWatch Alarms
        # ----------------------------------------------------

        try:
            response = cloudwatch.describe_alarms(MaxRecords=100)

            for alarm in response.get("MetricAlarms", []):
                result["alarms"].append({
                    "name": alarm.get("AlarmName", ""),
                    "state": alarm.get("StateValue", "UNKNOWN"),
                    "reason": alarm.get("StateReason", ""),
                    "updated": (
                        alarm.get("StateUpdatedTimestamp").isoformat()
                        if alarm.get("StateUpdatedTimestamp")
                        else ""
                    )
                })

        except (BotoCoreError, ClientError) as exc:
            result["errors"].append("CloudWatch: " + str(exc))

        # ----------------------------------------------------
        # 2. Normal CloudTrail Management Events
        # ----------------------------------------------------

        try:
            response = cloudtrail.lookup_events(MaxResults=20)

            for item in response.get("Events", []):
                result["events"].append({
                    "time": (
                        item.get("EventTime").isoformat()
                        if item.get("EventTime")
                        else ""
                    ),
                    "name": item.get("EventName", ""),
                    "source": item.get("EventSource", ""),
                    "id": item.get("EventId", "")
                })

        except (BotoCoreError, ClientError) as exc:
            result["errors"].append("CloudTrail: " + str(exc))

        # ----------------------------------------------------
        # 3. CloudTrail Insights Events
        # ----------------------------------------------------

        try:
            response = cloudtrail.lookup_events(
                EventCategory="insight",
                MaxResults=50
            )

            for item in response.get("Events", []):
                raw_event = item.get("CloudTrailEvent", "{}")

                try:
                    event_data = json.loads(raw_event)
                except (json.JSONDecodeError, TypeError):
                    event_data = {}

                details = event_data.get("insightDetails", {})

                if not details:
                    continue

                result["insights"].append({
                    "time": (
                        item.get("EventTime").isoformat()
                        if item.get("EventTime")
                        else ""
                    ),
                    "type": details.get(
                        "insightType",
                        "Unknown"
                    ),
                    "state": details.get(
                        "state",
                        "Unknown"
                    ),
                    "source": details.get(
                        "eventSource",
                        item.get("EventSource", "")
                    ),
                    "event": details.get(
                        "eventName",
                        item.get("EventName", "")
                    ),
                    "context": json.dumps(
                        details.get("insightContext", {}),
                        ensure_ascii=False
                    )
                })

        except (BotoCoreError, ClientError) as exc:
            result["errors"].append(
                "CloudTrail Insights: " + str(exc)
            )

        # ----------------------------------------------------
        # 4. AWS Config Compliance
        # ----------------------------------------------------

        try:
            response = config.describe_compliance_by_config_rule()

            for item in response.get("ComplianceByConfigRules", []):
                summary = item.get("Compliance", {}).get(
                    "ComplianceContributorCount", {}
                )

                result["compliance"].append({
                    "rule": item.get("ConfigRuleName", ""),
                    "status": item.get("Compliance", {}).get(
                        "ComplianceType", "UNKNOWN"
                    ),
                    "compliant": (
                        summary.get("CappedCount", 0)
                        if summary.get("CappedCount") is not None
                        else 0
                    )
                })

        except (BotoCoreError, ClientError) as exc:
            result["errors"].append("AWS Config: " + str(exc))

        # ----------------------------------------------------
        # 5. Dashboard Counts
        # ----------------------------------------------------

        result["counts"] = {
            "alarms": len(result["alarms"]),
            "alarm": sum(
                1 for x in result["alarms"] if x["state"] == "ALARM"
            ),
            "ok": sum(
                1 for x in result["alarms"] if x["state"] == "OK"
            ),
            "events": len(result["events"]),
            "insights": len(result["insights"]),
            "rules": len(result["compliance"]),
            "non_compliant": sum(
                1 for x in result["compliance"]
                if x["status"] == "NON_COMPLIANT"
            )
        }

        return jsonify(result)

    if __name__ == "__main__":
        app.run(host="127.0.0.1", port=8000)
    PYAPP

    cat > /opt/aws-soc-dashboard/templates/index.html <<'HTML'
    <!doctype html>
    <html lang="en">
    <head>
      <meta charset="utf-8">
      <meta name="viewport" content="width=device-width,initial-scale=1">
      <meta name="theme-color" content="#171719">
      <title>AWS Security Monitoring Dashboard</title>

      <style>
        :root {
          color-scheme: dark;
          --bg: #3436a7;
          --shell: #19191d;
          --header: #050506;
          --panel: #29292c;
          --panel-2: #242427;
          --line: #3b3b40;
          --text: #f4f4f5;
          --muted: #a7a7ad;
          --blue: #5598e8;
          --green: #70b486;
          --orange: #ee9b35;
          --purple: #a65aa7;
          --red: #df626b;
          --cyan: #26b7d0;
        }

        * { box-sizing: border-box; }

        body {
          margin: 0;
          min-height: 100vh;
          padding: 28px;
          color: var(--text);
          background: linear-gradient(120deg, #3d36b4 0%, #3157d4 48%, #08a9c8 100%);
          font: 14px/1.45 Inter, ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif;
        }

        .dashboard {
          max-width: 1450px;
          min-height: calc(100vh - 56px);
          margin: 0 auto;
          overflow: hidden;
          border: 1px solid rgba(255,255,255,.12);
          border-radius: 15px;
          background: var(--shell);
          box-shadow: 0 18px 55px rgba(0,0,0,.38);
        }

        header {
          min-height: 62px;
          padding: 14px 22px;
          display: flex;
          align-items: center;
          justify-content: space-between;
          gap: 18px;
          background: var(--header);
          border-bottom: 1px solid #303035;
        }

        .brand {
          display:flex;
          align-items:center;
          gap:12px;
          min-width:0;
        }

        .brand-mark {
          width: 13px;
          height: 25px;
          border-radius: 3px;
          background: linear-gradient(180deg,var(--cyan),var(--blue));
          clip-path: polygon(0 0,100% 0,100% 72%,45% 100%,0 100%);
          flex: 0 0 auto;
        }

        h1 {
          margin:0;
          font-size:21px;
          letter-spacing:-.35px;
          font-weight:750;
        }

        .header-right {
          display:flex;
          align-items:center;
          gap:16px;
          color:#d5d5da;
        }

        .connected {
          display:flex;
          align-items:center;
          gap:7px;
          font-size:12px;
          white-space:nowrap;
        }

        .dot {
          width:8px;
          height:8px;
          border-radius:50%;
          background:var(--green);
          box-shadow:0 0 10px rgba(112,180,134,.55);
        }

        button {
          border:1px solid #4a4a52;
          border-radius:6px;
          padding:7px 11px;
          background:#25252a;
          color:var(--text);
          cursor:pointer;
          font:inherit;
        }

        button:hover { background:#35353c; }

        main { padding: 12px 17px 10px; }

        .layout {
          display:grid;
          grid-template-columns:minmax(0,1.04fr) minmax(0,1fr);
          grid-template-areas:
            "alarms trail"
            "insights insights"
            "lower-left activity";
          gap:10px;
          align-items:stretch;
        }

        .panel {
          min-width:0;
          padding:13px 14px 15px;
          background:var(--panel);
          border:1px solid #303035;
          border-radius:3px;
        }

        .panel h2 {
          margin:0 0 12px;
          font-size:16px;
          font-weight:650;
        }

        .alarms {
          grid-area:alarms;
          min-height:270px;
        }

        .trail {
          grid-area:trail;
          min-height:270px;
        }

        .insights {
          grid-area:insights;
          min-height:250px;
        }

        .lower-left {
          grid-area:lower-left;
          display:grid;
          grid-template-columns:minmax(0,1.15fr) minmax(175px,.72fr);
          gap:10px;
          min-height:340px;
        }

        .activity {
          grid-area:activity;
          min-height:340px;
        }

        .subpanel {
          min-width:0;
          padding:13px;
          background:var(--panel);
          border:1px solid #303035;
        }

        .subpanel h2 {
          margin:0 0 12px;
          font-size:16px;
        }

        .chart-area {
          min-height:180px;
          display:flex;
          align-items:center;
          justify-content:center;
        }

        .legend {
          display:flex;
          flex-wrap:wrap;
          justify-content:center;
          gap:12px 18px;
          margin-top:8px;
          color:#d0d0d4;
          font-size:11px;
        }

        .legend span {
          display:inline-flex;
          align-items:center;
          gap:6px;
        }

        .swatch {
          width:9px;
          height:9px;
          border-radius:50%;
          display:inline-block;
        }

        .empty {
          color:var(--muted);
          font-size:13px;
          text-align:center;
          padding:34px 8px;
        }

        .bar-list {
          width:100%;
          display:grid;
          gap:13px;
          padding:8px 2px;
        }

        .bar-row {
          display:grid;
          grid-template-columns:minmax(90px, .8fr) minmax(90px,2fr) 35px;
          align-items:center;
          gap:10px;
        }

        .bar-label {
          overflow:hidden;
          text-overflow:ellipsis;
          white-space:nowrap;
          color:#d8d8dc;
          font-size:12px;
        }

        .bar-track {
          height:13px;
          background:#3a3a40;
          border-radius:2px;
          overflow:hidden;
        }

        .bar-fill {
          height:100%;
          min-width:0;
          border-radius:2px;
        }

        .bar-value {
          color:#e6e6e9;
          text-align:right;
          font-size:12px;
          font-variant-numeric:tabular-nums;
        }

        .donut-wrap {
          display:flex;
          align-items:center;
          justify-content:center;
          gap:22px;
          min-height:240px;
          flex-wrap:wrap;
        }

        .donut {
          width:178px;
          height:178px;
          flex:0 0 auto;
          border-radius:50%;
          position:relative;
          background:conic-gradient(#70b486 0deg 0deg,#df626b 0deg 0deg,#ee9b35 0deg 0deg,#5598e8 0deg 360deg);
        }

        .donut:after {
          content:"";
          position:absolute;
          inset:35px;
          border-radius:50%;
          background:var(--panel);
        }

        .donut-center {
          position:absolute;
          inset:0;
          z-index:1;
          display:flex;
          flex-direction:column;
          align-items:center;
          justify-content:center;
          pointer-events:none;
        }

        .donut-center strong { font-size:27px; }

        .donut-center small {
          color:var(--muted);
          font-size:11px;
        }

        .donut-legend {
          display:grid;
          gap:9px;
          font-size:11px;
          color:#d7d7db;
        }

        .donut-legend div {
          display:flex;
          align-items:center;
          gap:7px;
        }

        .notes {
          display:flex;
          flex-direction:column;
          gap:13px;
        }

        .note {
          color:#d1d1d5;
          font-size:12px;
          line-height:1.45;
        }

        .note strong {
          display:block;
          color:#f0f0f2;
          margin-bottom:3px;
        }

        .note-icon {
          color:#f2bd43;
          margin-right:5px;
        }

        .table-wrap { overflow:auto; }

        table {
          width:100%;
          border-collapse:collapse;
          min-width:410px;
        }

        th,td {
          padding:10px 8px;
          border-bottom:1px solid var(--line);
          text-align:left;
          font-size:11px;
          vertical-align:top;
        }

        th {
          color:#aaaab1;
          font-weight:650;
          white-space:nowrap;
        }

        td { color:#dedee2; }

        .pill {
          display:inline-block;
          padding:3px 7px;
          border-radius:20px;
          font-size:10px;
          font-weight:700;
          background:#414149;
          white-space:nowrap;
        }

        .ALARM,.NON_COMPLIANT {
          color:#ffadb3;
          background:#512b32;
        }

        .OK,.COMPLIANT {
          color:#9ce0b0;
          background:#244633;
        }

        .INSUFFICIENT_DATA,.NOT_APPLICABLE {
          color:#f3cb85;
          background:#4b3d24;
        }

        .START {
          color:#f3cb85;
          background:#4b3d24;
        }

        .END {
          color:#9ce0b0;
          background:#244633;
        }

        .footer {
          display:flex;
          justify-content:space-between;
          gap:12px;
          padding:15px 4px 5px;
          color:#9999a1;
          font-size:10px;
        }

        .footer-left {
          display:flex;
          align-items:center;
          gap:7px;
        }

        .footer .dot {
          width:7px;
          height:7px;
        }

        .error {
          color:#ffabb2;
          font-size:12px;
          white-space:pre-wrap;
          padding:0 4px;
        }

        @media(max-width:900px) {
          body { padding:12px; }

          .layout {
            grid-template-columns:1fr;
            grid-template-areas:
              "alarms"
              "trail"
              "insights"
              "lower-left"
              "activity";
          }

          .lower-left { min-height:unset; }
        }

        @media(max-width:560px) {
          body { padding:0; }

          .dashboard {
            min-height:100vh;
            border-radius:0;
          }

          header {
            padding:13px;
            align-items:flex-start;
          }

          h1 { font-size:16px; }

          .header-right {
            flex-direction:column;
            align-items:flex-end;
            gap:7px;
          }

          main { padding:9px; }

          .lower-left { grid-template-columns:1fr; }

          .donut-wrap { gap:14px; }

          .footer { flex-direction:column; }
        }
      </style>
    </head>

    <body>
      <div class="dashboard">

        <header>
          <div class="brand">
            <span class="brand-mark"></span>
            <h1>AWS Security Monitoring Dashboard</h1>
          </div>

          <div class="header-right">
            <div class="connected">
              <span class="dot"></span>
              <span id="connection">Connecting to AWS</span>
            </div>

            <button type="button" onclick="loadData()">Refresh</button>
          </div>
        </header>

        <main>

          <div class="layout">

            <section class="panel alarms">
              <h2>CloudWatch Alarm Breakdown</h2>
              <div id="alarmChart" class="chart-area">
                <div class="empty">Loading alarm data…</div>
              </div>
              <div id="alarmLegend" class="legend"></div>
            </section>

            <section class="panel trail">
              <h2>CloudTrail Events by Source</h2>
              <div id="sourceChart" class="chart-area">
                <div class="empty">Loading CloudTrail data…</div>
              </div>
            </section>

            <!-- CloudTrail Insights Section -->
            <section class="panel insights">
              <h2>CloudTrail Insights Events</h2>

              <div class="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Insight Type</th>
                      <th>State</th>
                      <th>Event</th>
                      <th>Source</th>
                      <th>Time</th>
                      <th>Context</th>
                    </tr>
                  </thead>

                  <tbody id="insightRows">
                    <tr>
                      <td colspan="6">Loading Insights...</td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </section>

            <div class="lower-left">

              <section class="subpanel">
                <h2>AWS Config Compliance</h2>

                <div id="complianceChart" class="donut-wrap">
                  <div class="empty">Loading compliance data…</div>
                </div>
              </section>

              <section class="subpanel notes">
                <h2>Notes</h2>

                <div class="note">
                  <strong>
                    <span class="note-icon">⚠</span>
                    Monitoring status
                  </strong>
                  <span id="monitoringNote">
                    Waiting for the first AWS API response.
                  </span>
                </div>

                <div class="note">
                  <strong>
                    <span class="note-icon">◆</span>
                    Data sources
                  </strong>
                  CloudWatch alarms, CloudTrail management events,
                  CloudTrail Insights, and AWS Config compliance rules.
                </div>

                <div class="note">
                  <strong>
                    <span class="note-icon">◷</span>
                    Refresh interval
                  </strong>
                  Dashboard data refreshes automatically every 60 seconds.
                </div>

                <div class="note">
                  <strong>
                    <span class="note-icon">ℹ</span>
                    Region
                  </strong>
                  <span id="region">—</span>
                </div>
              </section>

            </div>

            <section class="panel activity">
              <h2>Recent CloudTrail Activity</h2>

              <div class="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Event</th>
                      <th>Source</th>
                      <th>Time</th>
                    </tr>
                  </thead>

                  <tbody id="eventRows">
                    <tr>
                      <td colspan="3">Loading events…</td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </section>

          </div>

          <p id="errors" class="error"></p>

          <div class="footer">
            <div class="footer-left">
              <span class="dot"></span>
              <span id="footerStatus">Connecting</span>
            </div>

            <span>
              Read-only AWS security view · Auto-refresh every 60 seconds ·
              <span id="updated">Not refreshed yet</span>
            </span>
          </div>

        </main>
      </div>

      <script>
        const COLORS = {
          OK:'#70b486',
          ALARM:'#df626b',
          INSUFFICIENT_DATA:'#ee9b35',
          COMPLIANT:'#70b486',
          NON_COMPLIANT:'#df626b',
          NOT_APPLICABLE:'#5598e8',
          UNKNOWN:'#88888f'
        };

        const esc = value => String(value ?? '').replace(
          /[&<>"']/g,
          c => ({
            '&':'&amp;',
            '<':'&lt;',
            '>':'&gt;',
            '"':'&quot;',
            "'":'&#39;'
          }[c])
        );

        const fmtTime = value =>
          value ? new Date(value).toLocaleString() : '—';

        // ----------------------------------------------------
        // CloudWatch Alarm Chart
        // ----------------------------------------------------

        function renderAlarmChart(alarms) {
          const states = ['OK','ALARM','INSUFFICIENT_DATA'];

          const counts = Object.fromEntries(
            states.map(s => [
              s,
              alarms.filter(a => a.state === s).length
            ])
          );

          const total = alarms.length;
          const chart = document.getElementById('alarmChart');
          const legend = document.getElementById('alarmLegend');

          if (!total) {
            chart.innerHTML =
              '<div class="empty">No CloudWatch metric alarms were returned.</div>';
            legend.innerHTML = '';
            return;
          }

          const segments = states.map(state => {
            const width = counts[state] / total * 100;

            return `<div style="width:$${width}%;background:$${COLORS[state]}"
              title="$${state}: $${counts[state]}"></div>`;
          }).join('');

          chart.innerHTML = `
            <div style="width:100%;padding:20px 8px">
              <div style="display:flex;height:35px;width:100%;overflow:hidden;border-radius:3px;background:#3a3a40">
                $${segments}
              </div>

              <div style="display:flex;justify-content:space-between;margin-top:14px;color:#aaaab1;font-size:11px">
                <span>0</span>
                <span>$${total} total alarms</span>
              </div>

              <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:8px;margin-top:23px">
                $${states.map(s => `
                  <div style="text-align:center">
                    <strong style="display:block;font-size:25px;color:$${COLORS[s]}">
                      $${counts[s]}
                    </strong>
                    <small style="color:#b8b8be">
                      $${s.replace('_',' ')}
                    </small>
                  </div>
                `).join('')}
              </div>
            </div>
          `;

          legend.innerHTML = states.map(s => `
            <span>
              <i class="swatch" style="background:$${COLORS[s]}"></i>
              $${s.replace('_',' ')}
            </span>
          `).join('');
        }

        // ----------------------------------------------------
        // CloudTrail Events by Source
        // ----------------------------------------------------

        function renderSourceChart(events) {
          const counts = {};

          events.forEach(e => {
            const key = e.source || 'Unknown';
            counts[key] = (counts[key] || 0) + 1;
          });

          const rows = Object.entries(counts)
            .sort((a,b) => b[1]-a[1])
            .slice(0,6);

          const chart = document.getElementById('sourceChart');

          if (!rows.length) {
            chart.innerHTML =
              '<div class="empty">No recent CloudTrail events were returned.</div>';
            return;
          }

          const max = Math.max(...rows.map(x => x[1]), 1);

          chart.innerHTML = `
            <div class="bar-list">
              $${rows.map(([name,count],i) => `
                <div class="bar-row">
                  <span class="bar-label" title="$${esc(name)}">
                    $${esc(name)}
                  </span>

                  <div class="bar-track">
                    <div class="bar-fill"
                      style="width:$${count/max*100}%;background:$${[
                        '#5598e8',
                        '#70b486',
                        '#ee9b35',
                        '#a65aa7',
                        '#26b7d0',
                        '#df626b'
                      ][i]}">
                    </div>
                  </div>

                  <span class="bar-value">$${count}</span>
                </div>
              `).join('')}
            </div>
          `;
        }

        // ----------------------------------------------------
        // CloudTrail Insights Events
        // ----------------------------------------------------

        function renderInsights(insights) {
          const target = document.getElementById('insightRows');

          if (!insights.length) {
            target.innerHTML = `
              <tr>
                <td colspan="6">
                  No CloudTrail Insights events returned.
                </td>
              </tr>
            `;
            return;
          }

          target.innerHTML = insights.map(item => {
            const state = String(item.state || 'Unknown').toUpperCase();

            return `
              <tr>
                <td>$${esc(item.type)}</td>

                <td>
                  <span class="pill $${esc(state)}">
                    $${esc(item.state)}
                  </span>
                </td>

                <td>$${esc(item.event)}</td>

                <td>$${esc(item.source)}</td>

                <td>$${esc(fmtTime(item.time))}</td>

                <td title="$${esc(item.context)}">
                  $${esc(item.context).slice(0,150)}
                </td>
              </tr>
            `;
          }).join('');
        }

        // ----------------------------------------------------
        // AWS Config Compliance
        // ----------------------------------------------------

        function renderComplianceChart(rules) {
          const states = [
            'COMPLIANT',
            'NON_COMPLIANT',
            'NOT_APPLICABLE',
            'INSUFFICIENT_DATA'
          ];

          const counts = Object.fromEntries(
            states.map(s => [
              s,
              rules.filter(r => r.status === s).length
            ])
          );

          const total = rules.length;
          const target = document.getElementById('complianceChart');

          if (!total) {
            target.innerHTML =
              '<div class="empty">No AWS Config compliance rules were returned.</div>';
            return;
          }

          let cursor = 0;

          const stops = states.map(s => {
            const start = cursor;
            cursor += counts[s] / total * 100;

            return `$${COLORS[s]} $${start}% $${cursor}%`;
          }).join(',');

          target.innerHTML = `
            <div class="donut"
              style="background:conic-gradient($${stops})">

              <div class="donut-center">
                <strong>$${total}</strong>
                <small>CONFIG RULES</small>
              </div>
            </div>

            <div class="donut-legend">
              $${states.map(s => `
                <div>
                  <i class="swatch" style="background:$${COLORS[s]}"></i>
                  <span>$${s.replace('_',' ')}</span>
                  <b style="margin-left:auto">$${counts[s]}</b>
                </div>
              `).join('')}
            </div>
          `;
        }

        // ----------------------------------------------------
        // Load Dashboard Data
        // ----------------------------------------------------

        async function loadData() {
          const connection = document.getElementById('connection');

          try {
            const response = await fetch(
              '/api/overview',
              {cache:'no-store'}
            );

            if (!response.ok) {
              throw new Error(
                'Dashboard API returned HTTP ' + response.status
              );
            }

            const data = await response.json();

            renderAlarmChart(data.alarms || []);

            renderSourceChart(data.events || []);

            // Display CloudTrail Insights separately.
            renderInsights(data.insights || []);

            renderComplianceChart(data.compliance || []);

            // Normal CloudTrail Events Table.
            const events = data.events || [];

            document.getElementById('eventRows').innerHTML =
              events.slice(0,12).map(e => `
                <tr>
                  <td>$${esc(e.name)}</td>
                  <td>$${esc(e.source)}</td>
                  <td>$${esc(fmtTime(e.time))}</td>
                </tr>
              `).join('') ||
              '<tr><td colspan="3">No recent events returned</td></tr>';

            document.getElementById('region').textContent =
              data.region || '—';

            const alarmCount =
              (data.counts || {}).alarm || 0;

            const nonCompliant =
              (data.counts || {}).non_compliant || 0;

            const insightCount =
              (data.counts || {}).insights || 0;

            let monitoringMessage =
              `$${alarmCount} alarm(s) in ALARM state, ` +
              `$${nonCompliant} non-compliant Config rule(s), ` +
              `and $${insightCount} CloudTrail Insight event(s).`;

            document.getElementById('monitoringNote').textContent =
              alarmCount || nonCompliant || insightCount
                ? monitoringMessage
                : 'No ALARM state, non-compliant Config rules, or Insights events were reported by the returned data.';

            document.getElementById('errors').textContent =
              (data.errors || []).join(' | ');

            connection.textContent = 'Connected to AWS APIs';

            document.getElementById('footerStatus').textContent =
              'Connected';

            document.getElementById('updated').textContent =
              'Last refreshed ' + new Date().toLocaleTimeString();

          } catch (error) {
            connection.textContent = 'API unavailable';

            document.getElementById('footerStatus').textContent =
              'Connection issue';

            document.getElementById('errors').textContent =
              'Unable to load dashboard data: ' + error.message;
          }
        }

        loadData();

        setInterval(loadData, 60000);
      </script>
    </body>
    </html>
    HTML

    cat > /etc/systemd/system/aws-soc-dashboard.service <<'SERVICE'
    [Unit]
    Description=AWS SOC Dashboard API
    After=network-online.target
    Wants=network-online.target

    [Service]
    Type=simple
    User=ec2-user
    Group=ec2-user
    WorkingDirectory=/opt/aws-soc-dashboard
    ExecStart=/opt/aws-soc-dashboard/venv/bin/python /opt/aws-soc-dashboard/app.py
    Restart=always
    RestartSec=5
    Environment=PYTHONUNBUFFERED=1

    [Install]
    WantedBy=multi-user.target
    SERVICE

    chown -R ec2-user:ec2-user /opt/aws-soc-dashboard

    systemctl daemon-reload
    systemctl enable --now aws-soc-dashboard

    cat > /etc/nginx/conf.d/aws-soc-dashboard.conf <<'NGINX'
    server {
      listen 80 default_server;
      server_name _;

      location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
      }
    }
    NGINX

    nginx -t
    systemctl enable --now nginx
    systemctl restart nginx
  USERDATA
  )

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = 8
    encrypted             = true
    delete_on_termination = true
  }

  depends_on = [
    aws_iam_role_policy_attachment.application_ssm,
    aws_iam_role_policy.application_dashboard_readonly,
    aws_route.private_nat
  ]

  tags = {
    Name        = "${var.project_name}-application-${count.index + 1}"
    Environment = var.environment
    Purpose     = "sample-web-application"
  }
}

resource "aws_lb_target_group_attachment" "application" {
  count            = var.enable_application_stack ? length(aws_instance.application) : 0
  target_group_arn = aws_lb_target_group.application[0].arn
  target_id        = aws_instance.application[count.index].id
  port             = 80
}

# HTTP forwards in a lab without a certificate;
# otherwise it redirects to HTTPS.
resource "aws_lb_listener" "http_forward" {
  count             = var.enable_application_stack && var.alb_certificate_arn == "" ? 1 : 0
  load_balancer_arn = aws_lb.application[0].arn
  port              = 80
  protocol          = "HTTP"

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.application[0].arn
  }
}

resource "aws_lb_listener" "http_redirect" {
  count             = var.enable_application_stack && var.alb_certificate_arn != "" ? 1 : 0
  load_balancer_arn = aws_lb.application[0].arn
  port              = 80
  protocol          = "HTTP"

  default_action {
    type = "redirect"

    redirect {
      port        = "443"
      protocol    = "HTTPS"
      status_code = "HTTP_301"
    }
  }
}

resource "aws_lb_listener" "https" {
  count             = var.enable_application_stack && var.alb_certificate_arn != "" ? 1 : 0
  load_balancer_arn = aws_lb.application[0].arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = var.alb_certificate_arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.application[0].arn
  }
}
