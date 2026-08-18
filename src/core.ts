const RISK_CLAUSE_PATTERNS: Record<string, { pattern: RegExp; severity: number; category: string }> = {
  unlimited_liability: { pattern: /\b(unlimited\s+liability|liable\s+for\s+all|full\s+liability)\b/gi, severity: 9, category: "liability" },
  indemnification: { pattern: /\b(indemnif|hold\s+harmless|defend\s+and\s+indemnif)\b/gi, severity: 7, category: "liability" },
  auto_renewal: { pattern: /\b(auto[\s-]?renew|automatic\s+renewal|renew\s+automatically)\b/gi, severity: 5, category: "termination" },
  termination_penalty: { pattern: /\b(early\s+termination\s+fee|penalty\s+for\s+cancellation|termination\s+penalty)\b/gi, severity: 6, category: "termination" },
  ip_assignment: { pattern: /\b(assign(?:s|ed)?\s+(?:all|any)\s+(?:right|ip|intellectual\s+property|invention)|work[\s-]made[\s-]for[\s-]hire)\b/gi, severity: 8, category: "ip" },
  non_compete: { pattern: /\b(non[\s-]?compete|non[\s-]?competing|shall\s+not\s+compete)\b/gi, severity: 7, category: "restrictive" },
  non_solicit: { pattern: /\b(non[\s-]?solicit|shall\s+not\s+solicit|solicitation\s+restriction)\b/gi, severity: 5, category: "restrictive" },
  unlimited_warranty: { pattern: /\b(no\s+warranty|as[\s-]is|without\s+warranty|all\s+warranties\s+disclaimed)\b/gi, severity: 7, category: "warranty" },
  force_majeure: { pattern: /\b(force\s+majeure|act\s+of\s+god|unforeseeable\s+events)\b/gi, severity: 3, category: "force_majeure" },
  data_retention: { pattern: /\b(retain\s+(?:data|information)|data\s+retention|stored\s+for)\b/gi, severity: 4, category: "data" },
  arbitration: { pattern: /\b(arbitrat|binding\s+arbitration|mandatory\s+arbitration)\b/gi, severity: 6, category: "dispute" },
  jurisdiction: { pattern: /\b(governed\s+by|jurisdiction\s+of|laws\s+of\s+the)\b/gi, severity: 3, category: "dispute" },
  price_change: { pattern: /\b(price\s+change|may\s+change\s+pricing|adjust\s+(?:fees|pricing|rates))\b/gi, severity: 5, category: "pricing" },
  data_sharing: { pattern: /\b(share(?:s|d)?\s+(?:data|information|personal)|third[\s-]party\s+(?:sharing|access))\b/gi, severity: 6, category: "privacy" },
};

const STANDARD_COMPLIANCE: Record<string, RegExp> = {
  "gdpr": /\b(gdpr|general\s+data\s+protection\s+regulation|data\s+subject\s+rights|right\s+to\s+be\s+forgotten)\b/gi,
  "ccpa": /\b(ccpa|california\s+consumer\s+privacy|california\s+privacy)\b/gi,
  "soc2": /\b(soc\s*2|soc\s*ii|soc\s*2\s*compliant)\b/gi,
  "hipaa": /\b(hipaa|health\s+insurance\s+portability)\b/gi,
  "pci": /\b(pci[\s-]?dss|payment\s+card\s+industry)\b/gi,
};

function extractObligations(text: string): { party: string; obligation: string; deadline: string | null; urgency: string }[] {
  const obligations: { party: string; obligation: string; deadline: string | null; urgency: string }[] = [];

  const patterns = [
    /(?:shall|must|agrees?\s+to|is\s+required\s+to|will)\s+([^.!?]{10,100})/gi,
    /(?:responsible\s+for|obligated\s+to|duty\s+to)\s+([^.!?]{10,100})/gi,
  ];

  const partyPatterns = [
    /\b(client|customer|user|subscriber|buyer|purchaser|licensee|you|your)\b/gi,
    /\b(provider|company|vendor|supplier|licensor|we|our|us|seller)\b/gi,
  ];

  for (const pattern of patterns) {
    let match;
    while ((match = pattern.exec(text)) !== null) {
      const obligationText = match[1].trim();
      let party = "unknown";

      for (const partyPattern of partyPatterns) {
        const partyMatch = text.slice(Math.max(0, match.index - 200), match.index).match(partyPattern);
        if (partyMatch) {
          party = partyMatch[partyMatch.length - 1].toLowerCase();
          break;
        }
      }

      const deadlinePattern = /\b(within\s+(\d+)\s+(days?|months?|years?|weeks?)|by\s+(\w+\s+\d{1,2}(?:,?\s*\d{4})?)|before\s+(\w+\s+\d{1,2})|no\s+later\s+than\s+([^.!?]+))\b/i;
      const deadlineMatch = obligationText.match(deadlinePattern);
      const deadline = deadlineMatch ? deadlineMatch[0] : null;

      let urgency = "normal";
      if (deadline) {
        const daysMatch = deadline.match(/(\d+)\s*days?/);
        if (daysMatch && parseInt(daysMatch[1]) <= 7) urgency = "high";
        else if (daysMatch && parseInt(daysMatch[1]) <= 30) urgency = "medium";
      }
      if (/immediate|promptly|asap/i.test(obligationText)) urgency = "high";

      obligations.push({ party, obligation: obligationText.slice(0, 200), deadline, urgency });
    }
  }

  return obligations.slice(0, 20);
}

function detectChanges(oldText: string, newText: string): { type: string; location: string; oldContent: string; newContent: string }[] {
  const changes: { type: string; location: string; oldContent: string; newContent: string }[] = [];

  const oldSentences = oldText.split(/[.!?]+/).map(s => s.trim()).filter(Boolean);
  const newSentences = newText.split(/[.!?]+/).map(s => s.trim()).filter(Boolean);

  const oldSet = new Set(oldSentences);
  const newSet = new Set(newSentences);

  const removed = oldSentences.filter(s => !newSet.has(s));
  const added = newSentences.filter(s => !oldSet.has(s));

  for (const r of removed.slice(0, 10)) {
    const addedClosest = added.find(a => {
      const overlap = r.split(/\s+/).filter(w => a.toLowerCase().includes(w.toLowerCase())).length;
      return overlap > r.split(/\s+/).length * 0.3;
    });
    if (addedClosest) {
      changes.push({ type: "modified", location: r.slice(0, 50), oldContent: r.slice(0, 200), newContent: addedClosest.slice(0, 200) });
    } else {
      changes.push({ type: "removed", location: r.slice(0, 50), oldContent: r.slice(0, 200), newContent: "" });
    }
  }

  for (const a of added) {
    if (!removed.some(r => r.split(/\s+/).filter(w => a.toLowerCase().includes(w.toLowerCase())).length > r.split(/\s+/).length * 0.3)) {
      changes.push({ type: "added", location: a.slice(0, 50), oldContent: "", newContent: a.slice(0, 200) });
    }
  }

  return changes;
}

function checkCompliance(text: string): { isCompliant: boolean; frameworks: Record<string, boolean>; gaps: string[] } {
  const frameworks: Record<string, boolean> = {};
  const gaps: string[] = [];

  for (const [framework, pattern] of Object.entries(STANDARD_COMPLIANCE)) {
    frameworks[framework] = pattern.test(text);
  }

  if (!frameworks["gdpr"] && text.toLowerCase().includes("personal data")) {
    gaps.push("GDPR-related: Personal data handling mentioned but no GDPR compliance reference");
  }
  if (!frameworks["ccpa"] && text.toLowerCase().includes("california")) {
    gaps.push("CCPA-related: California mentioned but no CCPA compliance reference");
  }
  if (frameworks["soc2"] && !frameworks["gdpr"]) {
    gaps.push("SOC 2 present but GDPR compliance not confirmed");
  }

  const hasLiability = /\bliability\b/i.test(text);
  const hasWarranty = /\bwarranty\b/i.test(text);
  const hasTermination = /\bterminat/i.test(text);
  const hasDispute = /\b(dispute|arbitrat|litigation)\b/i.test(text);

  if (!hasLiability) gaps.push("No liability clause detected");
  if (!hasWarranty) gaps.push("No warranty clause detected");
  if (!hasTermination) gaps.push("No termination clause detected");
  if (!hasDispute) gaps.push("No dispute resolution clause detected");

  return {
    isCompliant: gaps.length === 0,
    frameworks,
    gaps,
  };
}

function computeRiskScore(clauses: { severity: number; category: string }[]): { score: number; level: string; breakdown: Record<string, number> } {
  const breakdown: Record<string, number> = {};
  for (const clause of clauses) {
    breakdown[clause.category] = (breakdown[clause.category] || 0) + clause.severity;
  }

  const totalRisk = Object.values(breakdown).reduce((sum, v) => sum + v, 0);
  const maxPossibleRisk = clauses.length * 10;
  const normalizedScore = maxPossibleRisk > 0 ? Math.round((totalRisk / maxPossibleRisk) * 100) : 0;

  let level = "Low";
  if (normalizedScore >= 70) level = "Critical";
  else if (normalizedScore >= 50) level = "High";
  else if (normalizedScore >= 30) level = "Medium";

  return { score: normalizedScore, level, breakdown };
}

export async function processItem(input: string, params: any = {}): Promise<any> {
  let contractText = "";
  let jurisdiction = "generic";
  let oldVersion: string | undefined;

  try {
    const parsed = JSON.parse(input);
    contractText = parsed.contractText || parsed.text || parsed.content || "";
    jurisdiction = parsed.jurisdiction || jurisdiction;
    oldVersion = parsed.oldVersion || parsed.previousVersion;
  } catch {
    contractText = input;
  }

  if (!contractText) {
    return {
      status: "completed", input, error: "No contract text provided",
      riskScore: null, obligations: [], changes: [], complianceStatus: null,
    };
  }

  const riskClauses: { severity: number; category: string; matchedText: string }[] = [];
  for (const [, { pattern, severity, category }] of Object.entries(RISK_CLAUSE_PATTERNS)) {
    let match;
    const p = new RegExp(pattern.source, pattern.flags);
    while ((match = p.exec(contractText)) !== null) {
      riskClauses.push({ severity, category, matchedText: match[0] });
    }
  }

  const riskScore = computeRiskScore(riskClauses);
  const obligations = extractObligations(contractText);
  const changes = oldVersion ? detectChanges(oldVersion, contractText) : [];
  const complianceStatus = checkCompliance(contractText);

  return {
    status: "completed", input,
    jurisdiction,
    riskScore,
    riskClauses: riskClauses.map(c => ({ severity: c.severity, category: c.category, text: c.matchedText })),
    obligations,
    obligationSummary: {
      total: obligations.length,
      byParty: obligations.reduce((acc, o) => { acc[o.party] = (acc[o.party] || 0) + 1; return acc; }, {} as Record<string, number>),
      highUrgency: obligations.filter(o => o.urgency === "high").length,
    },
    changes,
    changeSummary: {
      total: changes.length,
      added: changes.filter(c => c.type === "added").length,
      removed: changes.filter(c => c.type === "removed").length,
      modified: changes.filter(c => c.type === "modified").length,
    },
    complianceStatus,
    timestamp: new Date().toISOString(),
  };
}
