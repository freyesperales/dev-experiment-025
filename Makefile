# herald — offline A2A AgentCard auditor
# Pure stdlib; only dev dependency is pytest.

PY ?= python
CARD ?= fixtures/trojan_agent_card.json

.PHONY: help test demo run lint

help:
	@echo "make test   - run the test suite (pytest)"
	@echo "make demo   - audit the reference (clean) and trojan (malicious) cards"
	@echo "make run CARD=path/to/agent-card.json  - audit a single card"

test:
	$(PY) -m pytest -q

demo:
	@echo "=== reference (expect 100/A, exit 0) ==="
	-$(PY) main.py fixtures/reference_agent_card.json --context fixtures/reference_context.json --no-color
	@echo ""
	@echo "=== trojan (expect F, exit 1) ==="
	-$(PY) main.py fixtures/trojan_agent_card.json --context fixtures/trojan_context.json --no-color

run:
	$(PY) main.py $(CARD)

lint:
	$(PY) -m compileall herald
