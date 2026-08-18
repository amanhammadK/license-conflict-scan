# End-to-End Contract Review Pipeline

[![License: Commercial](https://img.shields.io/badge/License-Commercial-red.svg)](LICENSE)
[![Node.js 18+](https://img.shields.io/badge/Node.js-18+-green.svg)](https://nodejs.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.3+-blue.svg)](https://www.typescriptlang.org/)
[![MCP Compatible](https://img.shields.io/badge/MCP-Compatible-green.svg)](https://modelcontextprotocol.io/)

Enterprise-grade legal tech platform for automated contract analysis with risk assessment, clause extraction, obligation tracking, compliance checking, and intelligent routing. Delivered as an MCP server for integration with legal workflow systems.

## Features

- **Risk Assessment** — Pattern-based detection of 14+ risk categories with severity scoring
- **Obligation Extraction** — Automated identification of contractual obligations with party attribution and deadline detection
- **Compliance Checking** — GDPR, CCPA, SOC 2, HIPAA, and PCI-DSS compliance verification
- **Change Detection** — Contract version diffing with modification, addition, and removal tracking
- **Intelligent Routing** — Automatic routing to legal review or approval based on risk severity
- **LLM-Powered Analysis** — AI-enhanced contract understanding for complex clause interpretation
- **Risk Scoring** — Normalized 0–100 risk score with level classification (Low/Medium/High/Critical)
- **MCP Server** — Seamless integration with legal tech workflows

## Architecture

```
end-to-end-contract-review-pipeline/
├── src/
│   ├── core.ts            # Risk patterns, compliance rules, obligation extraction
│   ├── workflow.ts        # Pipeline orchestration
│   ├── activities/
│   │   ├── index.ts       # Activity implementations (extract, analyze, route)
│   │   └── llm.ts         # LLM integration for contract analysis
│   ├── llm.ts             # OpenAI API client
│   ├── mcpServer.ts       # MCP tool definitions and routing
│   └── index.ts           # Express server with SSE transport
├── tests/
├── Dockerfile
└── tsconfig.json
```

### Pipeline Flow

```
┌──────────────┐    ┌──────────────┐    ┌──────────────┐    ┌──────────────┐
│   Extract    │ →  │   Analyze    │ →  │    Route     │ →  │   Deliver    │
│   Text       │    │   Risks      │    │   Decision   │    │   Result     │
│              │    │   (LLM)      │    │              │    │              │
└──────────────┘    └──────────────┘    └──────────────┘    └──────────────┘
```

## Installation

### Prerequisites

- Node.js 18+
- npm

### Setup

```bash
# Clone the repository
git clone <repository-url>
cd end-to-end-contract-review-pipeline

# Install dependencies
npm install

# Copy environment configuration
cp .env.example .env
# Edit .env with your credentials
```

### Docker

```bash
docker build -t end-to-end-contract-review-pipeline .
docker run -p 8080:8080 --env-file .env end-to-end-contract-review-pipeline
```

## Usage

### Start the Server

```bash
npm run dev
# or
npm start
```

The server starts on port `8080` by default.

### Health Check

```bash
curl http://localhost:8080/health
```

### MCP Integration

Connect via SSE:

- **SSE Endpoint:** `http://localhost:8080/sse`
- **Message Endpoint:** `http://localhost:8080/message`

## API

### MCP Tools

#### `review_contract`

Reviews a contract end-to-end: extracts text, analyzes risks and obligations, checks compliance, and routes based on severity.

**Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `contractText` | string | Yes | Full contract text to analyze |
| `jurisdiction` | string | No | Governing law jurisdiction |

**Response:**

```json
{
  "status": "completed",
  "jurisdiction": "US",
  "riskScore": {
    "score": 45,
    "level": "Medium",
    "breakdown": { "liability": 16, "termination": 11, "ip": 8 }
  },
  "riskClauses": [
    { "severity": 7, "category": "liability", "text": "indemnify" }
  ],
  "obligations": [
    { "party": "client", "obligation": "shall provide access...", "deadline": "within 30 days", "urgency": "medium" }
  ],
  "complianceStatus": {
    "isCompliant": false,
    "frameworks": { "gdpr": true, "ccpa": false },
    "gaps": ["No termination clause detected"]
  },
  "changes": [],
  "timestamp": "2026-01-15T10:30:00.000Z"
}
```

## Risk Categories

| Category | Pattern | Severity |
|----------|---------|----------|
| Unlimited Liability | `unlimited liability`, `liable for all` | 9/10 |
| IP Assignment | `assign all rights`, `work-made-for-hire` | 8/10 |
| Indemnification | `indemnify`, `hold harmless` | 7/10 |
| Non-Compete | `non-compete`, `shall not compete` | 7/10 |
| Unlimited Warranty | `no warranty`, `as-is` | 7/10 |
| Arbitration | `binding arbitration`, `mandatory arbitration` | 6/10 |
| Termination Penalty | `early termination fee` | 6/10 |
| Data Sharing | `share data`, `third-party access` | 6/10 |
| Auto-Renewal | `auto-renew`, `automatic renewal` | 5/10 |
| Price Change | `price change`, `adjust pricing` | 5/10 |
| Data Retention | `data retention`, `stored for` | 4/10 |
| Force Majeure | `force majeure`, `act of god` | 3/10 |
| Jurisdiction | `governed by`, `laws of` | 3/10 |

## Compliance Frameworks

| Framework | Detection Pattern |
|-----------|-------------------|
| GDPR | `gdpr`, `data subject rights`, `right to be forgotten` |
| CCPA | `ccpa`, `california consumer privacy` |
| SOC 2 | `soc 2`, `soc ii`, `soc 2 compliant` |
| HIPAA | `hipaa`, `health insurance portability` |
| PCI-DSS | `pci-dss`, `payment card industry` |

## Risk Levels

| Score Range | Level | Action |
|-------------|-------|--------|
| 0–29 | Low | Auto-approve |
| 30–49 | Medium | Standard review |
| 50–69 | High | Legal review required |
| 70–100 | Critical | Executive review required |

## Environment Variables

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `PORT` | No | `8080` | Server port |
| `OPENAI_API_KEY` | Yes | — | OpenAI API key for LLM analysis |
| `OPENAI_BASE_URL` | No | `https://api.openai.com/v1` | OpenAI API base URL |
| `OPENAI_MODEL` | No | `gpt-4o-mini` | OpenAI model for analysis |

## Testing

```bash
npm test
```

## License

MIT License. See [LICENSE](LICENSE) for details.
