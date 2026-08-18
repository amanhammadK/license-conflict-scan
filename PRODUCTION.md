# end-to-end-contract-review-pipeline

Contract analysis pipeline with risk assessment and clause extraction

## Quick Start

```bash
npm install
cp .env.example .env
# Edit .env with your credentials
npm run dev
```

## Environment Variables

| Variable | Required |
|----------|----------|
| `OPENAI_API_KEY` | Required |

Copy `.env.example` to `.env` and fill in values.


## Tools

- **analyze** — Analyze contract for risks and key terms
- **route** — Route based on risk severity

## Docker

```bash
docker build -t end-to-end-contract-review-pipeline .
docker run -p 8080:8080 --env-file .env end-to-end-contract-review-pipeline
```

## Health Check

```bash
curl http://localhost:8080/health
```

## API

Connect via MCP protocol:
- **SSE endpoint:** `http://localhost:8080/sse`
- **Message endpoint:** `http://localhost:8080/message`

## License

MIT
