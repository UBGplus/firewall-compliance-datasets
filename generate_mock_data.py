"""
Mock Firewall Compliance Dataset Generator
Generates realistic firewall rule compliance datasets for three verticals:
  - Insurance  (NAIC, SOX, NIST, ISO 27001)
  - Finance    (PCI-DSS, SOX, FFIEC, GLBA, NIST)
  - Health     (HIPAA, HITECH, NIST, ISO 27001)
"""

import random
import openpyxl
from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
from openpyxl.utils import get_column_letter
from collections import defaultdict

random.seed(42)

# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

def rand_ipv4_host():
    return f"{random.randint(10,192)}.{random.randint(0,254)}.{random.randint(0,254)}.{random.randint(1,254)}"

def rand_subnet(prefix=None):
    prefixes = ["/8", "/16", "/24", "/32"]
    p = prefix or random.choice(prefixes)
    return f"{random.randint(10,200)}.{random.randint(0,254)}.{random.randint(0,254)}.0{p}"

def rand_cidr_or_any():
    return random.choice(["Any", rand_subnet("/16"), rand_subnet("/24"), rand_ipv4_host()])

def broad_subnet(src_or_dst):
    """Return True if the address looks broad (Any or /8 or /16)."""
    return "Any" in src_or_dst or "/8" in src_or_dst or "/16" in src_or_dst

# ---------------------------------------------------------------------------
# Vertical configs
# ---------------------------------------------------------------------------

VERTICALS = {
    "Insurance": {
        "vendors": ["Palo Alto", "Cisco ASA/FTD", "Fortinet", "Check Point"],
        "rule_prefix": "INS",
        "services": ["tcp", "udp", "tcp/udp", "icmp"],
        "critical_ports": [443, 8443, 3389, 22, 1521, 3306, 5432, 8080, 9090, 9200],
        "sensitive_ports": [1433, 5985, 5986, 6443, 27017],
        "port_ranges": ["1000-2000", "8000-9000", "3000-4000", "49152-65535"],
        "descriptions": [
            "Claims processing service access",
            "Policy management portal",
            "Actuarial data pipeline",
            "Agent portal external access",
            "Reinsurance partner connectivity",
            "Fraud detection system traffic",
            "Customer self-service portal",
            "Core insurance platform (CIP) API",
            "Document management system",
            "Regulatory reporting endpoint",
        ],
        "compliance_controls": [
            "NAIC MDL-668 Section 4",
            "NAIC MDL-668 Section 6",
            "SOX Section 404",
            "SOX Section 302",
            "ISO 27001 Annex A.13",
            "ISO 27001 Annex A.9",
            "NIST SP 800-41 Section 3.2",
            "NIST CSF PR.AC-3",
            "CIS Control 4.4",
            "CIS Control 8.7",
            "GLBA Safeguards Rule §314.4",
        ],
        "risk_reasons_pool": [
            "Rule unused for >90 days",
            "Broad subnet internet-facing",
            "Admin port (RDP/SSH) exposed externally",
            "Port range open without justification",
            "Missing justification/comment",
            "NAT hides source and logging disabled",
            "Shadowed by higher-priority deny rule",
            "Outbound access to unclassified destination",
            "Non-standard port for claims traffic",
            "Encrypted channel not enforced (port 80 allowed)",
            "PII data store directly reachable from DMZ",
        ],
    },
    "Finance": {
        "vendors": ["Palo Alto", "Cisco ASA/FTD", "Fortinet", "Check Point", "Juniper SRX"],
        "rule_prefix": "FIN",
        "services": ["tcp", "udp", "tcp/udp", "icmp", "https"],
        "critical_ports": [443, 8443, 3389, 22, 1521, 3306, 5432, 1433, 6379, 9200],
        "sensitive_ports": [8080, 8888, 27017, 5985, 15672],
        "port_ranges": ["1024-65535", "8000-9000", "5000-6000", "49152-65535"],
        "descriptions": [
            "Core banking system access",
            "Payment gateway connectivity",
            "Trading platform API",
            "ATM network management",
            "SWIFT messaging interface",
            "Regulatory reporting (FINRA/SEC)",
            "Anti-money-laundering (AML) engine",
            "Customer online banking portal",
            "Internal audit data lake",
            "Card network (Visa/MC) connectivity",
        ],
        "compliance_controls": [
            "PCI-DSS Req 1.3",
            "PCI-DSS Req 1.2.1",
            "PCI-DSS Req 10.2",
            "SOX Section 404",
            "SOX Section 302",
            "FFIEC IT Examination Handbook",
            "GLBA Safeguards Rule §314.4",
            "ISO 27001 Annex A.13",
            "NIST SP 800-41 Section 3.2",
            "CIS Control 4.4",
            "NIST CSF PR.AC-5",
        ],
        "risk_reasons_pool": [
            "Rule unused for >90 days",
            "Cardholder data environment (CDE) exposed",
            "Admin port (RDP/SSH) exposed externally",
            "Port range open without justification",
            "Missing justification/comment",
            "NAT hides source and logging disabled",
            "Shadowed by higher-priority deny rule",
            "Outbound access to unclassified destination",
            "Unencrypted financial data channel (port 80)",
            "Trading system accessible from general LAN",
            "SWIFT interface reachable from untrusted zone",
            "Broad subnet internet-facing",
        ],
    },
    "Health": {
        "vendors": ["Palo Alto", "Cisco ASA/FTD", "Fortinet", "Check Point"],
        "rule_prefix": "HLT",
        "services": ["tcp", "udp", "tcp/udp", "hl7", "dicom"],
        "critical_ports": [443, 8443, 3389, 22, 1521, 3306, 5432, 2575, 11112, 8080],
        "sensitive_ports": [1433, 5985, 27017, 6443, 9200],
        "port_ranges": ["2000-3000", "8000-9000", "11100-11200", "49152-65535"],
        "descriptions": [
            "EHR (Electronic Health Record) system access",
            "PACS imaging server connectivity",
            "HL7 FHIR API gateway",
            "Medical device network segment",
            "Telehealth platform traffic",
            "Lab results exchange (LIS integration)",
            "Pharmacy system connectivity",
            "Clinical decision support engine",
            "Patient portal external access",
            "HIPAA-compliant data backup replication",
        ],
        "compliance_controls": [
            "HIPAA §164.312(a)(1) – Access Control",
            "HIPAA §164.312(e)(2)(ii) – Encryption",
            "HIPAA §164.312(b) – Audit Controls",
            "HITECH Act Section 13401",
            "HITECH Act Section 13402",
            "ISO 27001 Annex A.9",
            "ISO 27001 Annex A.13",
            "NIST SP 800-66 Rev 2",
            "NIST CSF PR.AC-3",
            "CIS Control 4.4",
            "CIS Control 8.7",
        ],
        "risk_reasons_pool": [
            "Rule unused for >90 days",
            "PHI data store directly reachable from internet",
            "Admin port (RDP/SSH) exposed externally",
            "Port range open without justification",
            "Missing justification/comment",
            "NAT hides source and logging disabled",
            "Shadowed by higher-priority deny rule",
            "Medical device segment accessible from general LAN",
            "HL7/DICOM traffic unencrypted",
            "Patient portal allows unfiltered inbound connections",
            "Broad subnet internet-facing",
            "PHI backup channel not audited",
        ],
    },
}

# ---------------------------------------------------------------------------
# Rule generator
# ---------------------------------------------------------------------------

def pick_port(cfg):
    """Return a port string (single or range)."""
    choice = random.random()
    if choice < 0.55:
        return str(random.choice(cfg["critical_ports"]))
    elif choice < 0.75:
        return str(random.choice(cfg["sensitive_ports"]))
    else:
        return random.choice(cfg["port_ranges"])

def compute_risk(row, cfg):
    """Derive risk_level, risk_reasons, mapped_controls, compliance_score."""
    reasons = []
    controls = set()

    last_hit = row["last_hit_days"]
    if last_hit > 90:
        reasons.append(f"Rule unused for >{90} days ({last_hit} days)")
        controls.update(random.sample([c for c in cfg["compliance_controls"] if "8.7" in c or "3.2" in c or "MDL" in c or "Req 1" in c or "HIPAA" in c], k=min(2, len(cfg["compliance_controls"]))))

    if row["admin_ports_exposed"]:
        reasons.append("Admin port (RDP/SSH) exposed externally")
        controls.update(random.sample([c for c in cfg["compliance_controls"] if "AC" in c or "4.4" in c or "Annex A.9" in c or "Req 1" in c], k=min(2, len(cfg["compliance_controls"]))))

    if row["broad_subnet_internet_facing"]:
        reasons.append("Broad subnet internet-facing")
        controls.update(random.sample([c for c in cfg["compliance_controls"] if "3.2" in c or "Req 1" in c or "§314" in c or "HIPAA" in c], k=min(2, len(cfg["compliance_controls"]))))

    if row["missing_comment"]:
        reasons.append("Missing justification/comment")
        controls.update(random.sample(cfg["compliance_controls"], k=1))

    if row["port_range_open"]:
        reasons.append("Port range open without justification")
        controls.update(random.sample([c for c in cfg["compliance_controls"] if "8.7" in c or "Req 1" in c or "MDL" in c or "HIPAA" in c], k=min(2, len(cfg["compliance_controls"]))))

    if row["nat_hides_source_not_logged"]:
        reasons.append("NAT hides source and logging disabled")
        pool = [c for c in cfg["compliance_controls"] if "3.1" in c or "Req 10" in c or "Audit" in c or "302" in c]
        if not pool:
            pool = cfg["compliance_controls"]
        controls.update(random.sample(pool, k=min(2, len(pool))))

    if row["is_shadowed"]:
        reasons.append("Shadowed by higher-priority deny rule")
        controls.update(random.sample(cfg["compliance_controls"], k=1))

    n_issues = len(reasons)
    if n_issues == 0:
        risk_level = "Low"
        score = random.randint(75, 100)
    elif n_issues <= 2:
        risk_level = "Medium"
        score = random.randint(40, 74)
    else:
        risk_level = "High"
        score = random.randint(0, 39)

    return risk_level, "; ".join(reasons) if reasons else None, "; ".join(sorted(controls)) if controls else None, score

def generate_rules(vertical_name, cfg, n=1200):
    rows = []
    vendors = cfg["vendors"]

    for i in range(1, n + 1):
        rule_id = f"R{i:05d}"
        vendor = random.choice(vendors)
        rule_name = f"{cfg['rule_prefix']}_{vendor[:3].upper()}_{i:04d}"
        disabled = random.random() < 0.05
        source = rand_cidr_or_any()
        destination = rand_cidr_or_any()
        service = random.choice(cfg["services"])
        port = pick_port(cfg)
        action = random.choices(["ALLOW", "DENY"], weights=[0.65, 0.35])[0]
        logging_enabled = random.random() < 0.80
        last_hit_days = random.choices(
            [random.randint(0, 30), random.randint(31, 90), random.randint(91, 365), random.randint(366, 730)],
            weights=[0.40, 0.25, 0.20, 0.15]
        )[0]
        hit_count = random.randint(0, 5000) if last_hit_days < 365 else random.randint(0, 50)
        nat = random.choice([None, "static", "dynamic", "PAT"]) if random.random() < 0.30 else None
        description = random.choice(cfg["descriptions"]) if random.random() < 0.75 else None
        rule_position = random.randint(1, 10000)
        is_shadowed = random.random() < 0.07
        admin_port = port in [str(p) for p in [22, 3389, 5985, 5986, 6443]]
        admin_ports_exposed = admin_port and action == "ALLOW" and (broad_subnet(source) or broad_subnet(destination))
        broad_subnet_if = broad_subnet(source) or broad_subnet(destination)
        missing_comment = description is None
        port_range_open = "-" in port
        nat_hides_source_not_logged = (nat is not None) and (not logging_enabled)

        row = dict(
            rule_id=rule_id,
            vendor=vendor,
            rule_name=rule_name,
            disabled=disabled,
            source=source,
            destination=destination,
            service=service,
            port=port,
            action=action,
            logging_enabled=logging_enabled,
            last_hit_days=last_hit_days,
            hit_count=hit_count,
            nat=nat,
            description=description,
            rule_position=rule_position,
            is_shadowed=is_shadowed,
            admin_ports_exposed=admin_ports_exposed,
            broad_subnet_internet_facing=broad_subnet_if,
            missing_comment=missing_comment,
            port_range_open=port_range_open,
            nat_hides_source_not_logged=nat_hides_source_not_logged,
        )

        risk_level, risk_reasons, mapped_controls, score = compute_risk(row, cfg)
        row["risk_level"] = risk_level
        row["risk_reasons"] = risk_reasons
        row["mapped_controls"] = mapped_controls
        row["rule_compliance_score"] = score
        rows.append(row)

    return rows

# ---------------------------------------------------------------------------
# Vendor scores
# ---------------------------------------------------------------------------

def compute_vendor_scores(rules):
    totals = defaultdict(list)
    for r in rules:
        totals[r["vendor"]].append(r["rule_compliance_score"])
    return [{"vendor": v, "avg_rule_compliance_score": round(sum(scores) / len(scores), 2)}
            for v, scores in sorted(totals.items())]

# ---------------------------------------------------------------------------
# Excel styling helpers
# ---------------------------------------------------------------------------

HEADER_FILL = PatternFill(start_color="1F4E79", end_color="1F4E79", fill_type="solid")
HEADER_FONT = Font(name="Calibri", bold=True, color="FFFFFF", size=11)
RISK_FILLS = {
    "High":   PatternFill(start_color="FF4C4C", end_color="FF4C4C", fill_type="solid"),
    "Medium": PatternFill(start_color="FFD966", end_color="FFD966", fill_type="solid"),
    "Low":    PatternFill(start_color="92D050", end_color="92D050", fill_type="solid"),
}
THIN = Side(style="thin", color="BFBFBF")
BORDER = Border(left=THIN, right=THIN, top=THIN, bottom=THIN)

VERTICAL_ACCENT = {
    "Insurance": "2E75B6",
    "Finance":   "375623",
    "Health":    "833C0B",
}

def style_worksheet(ws, vertical_name, col_widths):
    accent = VERTICAL_ACCENT.get(vertical_name, "1F4E79")
    h_fill = PatternFill(start_color=accent, end_color=accent, fill_type="solid")

    for cell in ws[1]:
        cell.fill = h_fill
        cell.font = HEADER_FONT
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        cell.border = BORDER

    risk_col = None
    for idx, cell in enumerate(ws[1], 1):
        if cell.value == "risk_level":
            risk_col = idx

    for row in ws.iter_rows(min_row=2):
        for cell in row:
            cell.border = BORDER
            cell.alignment = Alignment(vertical="center", wrap_text=False)
        if risk_col:
            risk_cell = row[risk_col - 1]
            fill = RISK_FILLS.get(risk_cell.value)
            if fill:
                risk_cell.fill = fill
                risk_cell.font = Font(bold=True)

    for col_idx, width in enumerate(col_widths, 1):
        ws.column_dimensions[get_column_letter(col_idx)].width = width

    ws.row_dimensions[1].height = 30
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = ws.dimensions


RULES_COLUMNS = [
    "rule_id", "vendor", "rule_name", "disabled", "source", "destination",
    "service", "port", "action", "logging_enabled", "last_hit_days", "hit_count",
    "nat", "description", "rule_position", "is_shadowed", "admin_ports_exposed",
    "broad_subnet_internet_facing", "missing_comment", "port_range_open",
    "nat_hides_source_not_logged", "risk_level", "risk_reasons", "mapped_controls",
    "rule_compliance_score",
]

RULES_COL_WIDTHS = [9, 16, 26, 9, 20, 20, 10, 16, 9, 15, 13, 11, 10, 34, 14, 12, 18, 24, 14, 16, 26, 10, 52, 52, 20]
VENDOR_COL_WIDTHS = [22, 26]

# ---------------------------------------------------------------------------
# Write Excel file
# ---------------------------------------------------------------------------

def write_excel(vertical_name, rules, vendor_scores, output_path):
    wb = openpyxl.Workbook()

    # Rules sheet
    ws_rules = wb.active
    ws_rules.title = "rules"
    ws_rules.append(RULES_COLUMNS)
    for rule in rules:
        ws_rules.append([rule.get(c) for c in RULES_COLUMNS])
    style_worksheet(ws_rules, vertical_name, RULES_COL_WIDTHS)

    # Vendor scores sheet
    ws_scores = wb.create_sheet("vendor_scores")
    ws_scores.append(["vendor", "avg_rule_compliance_score"])
    for vs in vendor_scores:
        ws_scores.append([vs["vendor"], vs["avg_rule_compliance_score"]])
    style_worksheet(ws_scores, vertical_name, VENDOR_COL_WIDTHS)

    # Summary sheet
    ws_summary = wb.create_sheet("summary")
    high   = sum(1 for r in rules if r["risk_level"] == "High")
    medium = sum(1 for r in rules if r["risk_level"] == "Medium")
    low    = sum(1 for r in rules if r["risk_level"] == "Low")
    avg_score = round(sum(r["rule_compliance_score"] for r in rules) / len(rules), 2)

    summary_data = [
        ["Metric", "Value"],
        ["Vertical", vertical_name],
        ["Total Rules", len(rules)],
        ["High Risk Rules", high],
        ["Medium Risk Rules", medium],
        ["Low Risk Rules", low],
        ["Avg Compliance Score", avg_score],
        ["Vendors", len(vendor_scores)],
        ["Rules with Logging Enabled", sum(1 for r in rules if r["logging_enabled"])],
        ["Rules Missing Comments", sum(1 for r in rules if r["missing_comment"])],
        ["Shadowed Rules", sum(1 for r in rules if r["is_shadowed"])],
        ["Admin Ports Exposed", sum(1 for r in rules if r["admin_ports_exposed"])],
    ]

    for row_data in summary_data:
        ws_summary.append(row_data)

    # Style summary header
    for cell in ws_summary[1]:
        cell.fill = PatternFill(start_color=VERTICAL_ACCENT.get(vertical_name, "1F4E79"),
                                end_color=VERTICAL_ACCENT.get(vertical_name, "1F4E79"),
                                fill_type="solid")
        cell.font = HEADER_FONT
        cell.alignment = Alignment(horizontal="center")
        cell.border = BORDER

    for row in ws_summary.iter_rows(min_row=2):
        for cell in row:
            cell.border = BORDER

    ws_summary.column_dimensions["A"].width = 30
    ws_summary.column_dimensions["B"].width = 20

    wb.save(output_path)
    print(f"  Saved: {output_path}  ({len(rules)} rules, avg score={avg_score})")

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    for vertical_name, cfg in VERTICALS.items():
        print(f"\nGenerating {vertical_name} dataset...")
        rules = generate_rules(vertical_name, cfg, n=1200)
        vendor_scores = compute_vendor_scores(rules)
        fname = f"{vertical_name.lower()}_firewall_compliance.xlsx"
        write_excel(vertical_name, rules, vendor_scores, f"/home/user/firewall-compliance-datasets/{fname}")

    print("\nAll datasets generated successfully.")
