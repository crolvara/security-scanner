import { Document, Page, Text, View, StyleSheet } from "@react-pdf/renderer";
import type { Finding, Report, Severity } from "../types";
import { SEVERITY_LABEL, SEVERITY_ORDER, summaryText, formatDate } from "../ui";

/* Raw hex mirrors of the app's emerald design tokens (react-pdf can't read
   CSS custom properties, so the palette is duplicated here as literals). */
const C = {
  page: "#05100b",
  panel: "#0a1710",
  panel2: "#030806",
  border: "#123b24",
  borderStrong: "#1c5236",
  accent: "#10d977",
  accentSoft: "#0a2c1e",
  head: "#34d399",
  body: "#8fe3b6",
  dim: "#5f9c7d",
  faint: "#4a7d5f",
};

const SEV_HEX: Record<Severity, string> = {
  critical: "#10d977",
  high: "#1fc978",
  medium: "#2bb673",
  low: "#229e63",
  info: "#4a7d5f",
};

function gradeHex(grade: string | null | undefined): string {
  switch ((grade || "").toUpperCase()) {
    case "A": return "#34d399";
    case "B": return "#2fc98a";
    case "C": return "#2bb673";
    case "D": return "#229e63";
    case "E": return "#1c7a4d";
    default: return "#2f5e40";
  }
}

const s = StyleSheet.create({
  page: { backgroundColor: C.page, color: C.body, fontFamily: "Helvetica", fontSize: 10, paddingBottom: 48 },

  header: {
    flexDirection: "row", justifyContent: "space-between", alignItems: "flex-start",
    paddingTop: 30, paddingHorizontal: 40, paddingBottom: 16,
    borderBottomWidth: 1, borderBottomColor: C.border,
  },
  brand: { flexDirection: "row", alignItems: "center" },
  logo: {
    width: 30, height: 30, borderRadius: 7, borderWidth: 1, borderColor: C.borderStrong,
    backgroundColor: C.panel, color: C.accent, fontFamily: "Courier", fontSize: 13,
    textAlign: "center", paddingTop: 7, marginRight: 10,
  },
  brandTitle: { fontSize: 15, fontWeight: "bold", color: C.head },
  brandSub: { fontSize: 8.5, color: C.faint, marginTop: 2 },
  headerDate: { fontSize: 8.5, color: C.dim, textAlign: "right" },

  content: { paddingHorizontal: 40, paddingTop: 22 },

  hero: { flexDirection: "row", alignItems: "center" },
  gradeBox: {
    width: 92, height: 92, borderRadius: 10, borderWidth: 1, borderColor: C.border,
    backgroundColor: C.panel, alignItems: "center", justifyContent: "center", marginRight: 22,
  },
  gradeLetter: { fontSize: 42, fontWeight: "bold" },
  gradeScore: { fontSize: 9, color: C.faint, marginTop: 2 },
  h2: { fontSize: 15, fontWeight: "bold", color: C.head, marginBottom: 4 },
  url: { fontFamily: "Courier", fontSize: 10, color: C.accent },
  summary: { fontSize: 10.5, color: C.body, marginTop: 8 },

  chips: { flexDirection: "row", flexWrap: "wrap", marginTop: 12 },
  chip: {
    flexDirection: "row", alignItems: "center", borderWidth: 1, borderColor: C.border,
    backgroundColor: C.panel, borderRadius: 10, paddingVertical: 3, paddingHorizontal: 8,
    marginRight: 6, marginBottom: 6,
  },
  dot: { width: 6, height: 6, borderRadius: 3, marginRight: 5 },
  chipText: { fontSize: 8, color: C.body },

  sectionTitle: {
    fontSize: 11, fontWeight: "bold", color: C.accent, marginTop: 22, marginBottom: 11,
    textTransform: "uppercase", letterSpacing: 0.6,
  },

  catRow: { flexDirection: "row", alignItems: "center", marginBottom: 7 },
  catName: { width: 128, fontSize: 9, color: C.dim },
  catTrack: { flex: 1, height: 6, backgroundColor: C.panel2, borderRadius: 3, marginHorizontal: 8 },
  catFill: { height: 6, borderRadius: 3 },
  catScore: { width: 54, textAlign: "right", fontFamily: "Courier", fontSize: 8, color: C.faint },

  card: {
    borderWidth: 1, borderColor: C.border, borderLeftWidth: 3, borderRadius: 6,
    backgroundColor: C.panel, padding: 10, marginBottom: 8,
  },
  cardHead: { flexDirection: "row", alignItems: "center" },
  tag: {
    fontSize: 7.5, fontWeight: "bold", color: "#000000",
    paddingVertical: 2, paddingHorizontal: 6, borderRadius: 3,
  },
  cardTitle: { flex: 1, fontSize: 10.5, fontWeight: "bold", color: C.head, marginLeft: 8 },
  cardCat: { fontSize: 8, color: C.faint, marginLeft: 6 },
  desc: { fontSize: 9.5, color: C.body, marginTop: 5, lineHeight: 1.4 },
  evidence: {
    fontFamily: "Courier", fontSize: 8, color: C.body, backgroundColor: C.panel2,
    borderWidth: 1, borderColor: C.border, borderRadius: 5, padding: 7, marginTop: 6,
  },
  remediation: {
    backgroundColor: "#0c2418", borderWidth: 1, borderColor: C.borderStrong,
    borderRadius: 5, padding: 8, marginTop: 6,
  },
  remediationText: { fontSize: 9, color: C.body, lineHeight: 1.4 },
  remediationLabel: { color: C.accent, fontWeight: "bold" },
  refs: { flexDirection: "row", marginTop: 7 },
  refBadge: {
    fontSize: 7.5, color: C.body, backgroundColor: C.accentSoft, borderWidth: 1,
    borderColor: C.borderStrong, borderRadius: 3, paddingVertical: 2, paddingHorizontal: 6, marginRight: 6,
  },

  empty: {
    borderWidth: 1, borderColor: C.border, borderStyle: "dashed", borderRadius: 8,
    padding: 20, textAlign: "center", fontSize: 9.5, color: C.faint,
  },

  footer: {
    position: "absolute", bottom: 20, left: 40, right: 40, flexDirection: "row",
    justifyContent: "space-between", borderTopWidth: 1, borderTopColor: C.border, paddingTop: 6,
  },
  footerText: { fontSize: 7.5, color: C.faint },
});

function Chips({ counts }: { counts: Record<Severity, number> | null }) {
  return (
    <View style={s.chips}>
      {SEVERITY_ORDER.map((sev) => (
        <View key={sev} style={s.chip}>
          <View style={[s.dot, { backgroundColor: SEV_HEX[sev] }]} />
          <Text style={s.chipText}>{(counts?.[sev] ?? 0)} {SEVERITY_LABEL[sev]}</Text>
        </View>
      ))}
    </View>
  );
}

function FindingCard({ f }: { f: Finding }) {
  const color = f.ok ? C.accent : SEV_HEX[f.severity];
  return (
    <View style={[s.card, { borderLeftColor: color }]} wrap={false}>
      <View style={s.cardHead}>
        <Text style={[s.tag, { backgroundColor: color }]}>
          {f.ok ? "PASS" : SEVERITY_LABEL[f.severity].toUpperCase()}
        </Text>
        <Text style={s.cardTitle}>{f.title}</Text>
        <Text style={s.cardCat}>{f.category}</Text>
      </View>
      <Text style={s.desc}>{f.description}</Text>
      {f.evidence ? <Text style={s.evidence}>{f.evidence}</Text> : null}
      {!f.ok ? (
        <View style={s.remediation}>
          <Text style={s.remediationText}>
            <Text style={s.remediationLabel}>Recommendation: </Text>{f.remediation}
          </Text>
        </View>
      ) : null}
      {(f.owasp || f.cwe) ? (
        <View style={s.refs}>
          {f.owasp ? <Text style={s.refBadge}>{f.owasp}</Text> : null}
          {f.cwe ? <Text style={s.refBadge}>{f.cwe}</Text> : null}
        </View>
      ) : null}
    </View>
  );
}

export function ReportPdf({ report }: { report: Report }) {
  const score = report.score ?? 0;
  const issues = report.findings.filter((f) => !f.ok);
  const passed = report.findings.filter((f) => f.ok);

  return (
    <Document title={`Security report - ${report.target_url}`} author="API Security Scanner">
      <Page size="A4" style={s.page}>
        <View style={s.header} fixed>
          <View style={s.brand}>
            <Text style={s.logo}>&gt;_</Text>
            <View>
              <Text style={s.brandTitle}>API Security Scanner</Text>
              <Text style={s.brandSub}>Passive security audit of API endpoints</Text>
            </View>
          </View>
          {report.created_at ? (
            <Text style={s.headerDate}>Scanned on{"\n"}{formatDate(report.created_at)}</Text>
          ) : null}
        </View>

        <View style={s.content}>
          <View style={s.hero}>
            <View style={s.gradeBox}>
              <Text style={[s.gradeLetter, { color: gradeHex(report.grade) }]}>{report.grade ?? "-"}</Text>
              <Text style={s.gradeScore}>{score} / 100</Text>
            </View>
            <View style={{ flex: 1 }}>
              <Text style={s.h2}>Security score</Text>
              <Text style={s.url}>{report.target_url}</Text>
              <Text style={s.summary}>{summaryText(score, report.total_issues ?? 0)}</Text>
              <Chips counts={report.severity_counts} />
            </View>
          </View>

          {report.categories?.length ? (
            <View>
              <Text style={s.sectionTitle}>Category breakdown</Text>
              {report.categories.map((c) => (
                <View key={c.category} style={s.catRow}>
                  <Text style={s.catName}>{c.category}</Text>
                  <View style={s.catTrack}>
                    <View style={[s.catFill, { width: `${c.score}%`, backgroundColor: gradeHex(c.grade) }]} />
                  </View>
                  <Text style={s.catScore}>{c.score} · {c.grade}</Text>
                </View>
              ))}
            </View>
          ) : null}

          <Text style={s.sectionTitle}>Issues found ({issues.length})</Text>
          {issues.length === 0 ? (
            <Text style={s.empty}>No security issues found.</Text>
          ) : (
            issues.map((f, i) => <FindingCard key={`i-${f.check_id}-${i}`} f={f} />)
          )}

          {passed.length > 0 ? (
            <View>
              <Text style={s.sectionTitle}>Passed checks ({passed.length})</Text>
              {passed.map((f, i) => <FindingCard key={`p-${f.check_id}-${i}`} f={f} />)}
            </View>
          ) : null}
        </View>

        <View style={s.footer} fixed>
          <Text style={s.footerText}>API Security Scanner · Passive audit</Text>
          <Text style={s.footerText} render={({ pageNumber, totalPages }) => `${pageNumber} / ${totalPages}`} />
        </View>
      </Page>
    </Document>
  );
}
