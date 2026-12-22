# WebhookLab

**Test webhooks. Simulate failures. Build reliable integrations.**

WebhookLab is an open-source Python toolkit for testing webhook-based
integrations without depending on live third-party services.

## Planned features

- Webhook signature generation and verification
- Recording and replaying webhook requests
- Duplicate delivery simulation
- Retry and timeout simulation
- Event ordering tests
- Idempotency assertions
- Framework integrations
- Command-line tooling

## Development

Install locally:

    pip install -e ".[dev]"

Run tests:

    pytest

Run lint:

    ruff check .

## Project status

Early development. APIs and functionality are subject to change.

## License

MIT.
