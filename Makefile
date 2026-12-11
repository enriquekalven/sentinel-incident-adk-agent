.PHONY: install lint test eval run-web deploy-agent-engine tf-init tf-validate tf-plan

install:
	python3 -m pip install -e ".[dev]"

lint:
	ruff check sentinel_agent tests

test:
	pytest -v tests/

eval:
	pytest -v tests/test_eval_suite.py

run-web:
	adk web .

# Deploy to Vertex AI Agent Engine using Google Agents CLI / ADK CLI
deploy-agent-engine:
	adk deploy agent_engine \
		--project=$${GOOGLE_CLOUD_PROJECT} \
		--region=$${GOOGLE_CLOUD_LOCATION:-us-central1} \
		--display_name="sentinel-incident-adk-agent" \
		sentinel_agent

tf-init:
	cd infra/terraform && terraform init -backend=false

tf-validate:
	cd infra/terraform && terraform validate

tf-plan:
	cd infra/terraform && terraform plan
