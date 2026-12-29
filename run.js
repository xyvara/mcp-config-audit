import { auditConfig, markdownReport, SAMPLE_RISKY, SAMPLE_SAFE } from "./src/core.js";
for (const [label, sample] of [["RISKY SAMPLE", SAMPLE_RISKY], ["SAFE SAMPLE", SAMPLE_SAFE]]) {
  const r = auditConfig(sample);
  console.log(`\n===== ${label}: Grade ${r.grade} (${r.score}/100) — ${r.counts.critical} critical, ${r.counts.high} high, ${r.counts.medium} medium =====`);
  for (const f of r.findings) console.log(`[${f.severity.toUpperCase()}] ${f.server}: ${f.title}`);
}
console.log("\n--- Markdown report (risky) ---\n" + markdownReport(auditConfig(SAMPLE_RISKY)));
