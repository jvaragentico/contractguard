.PHONY: setup run api worker test build scan migrate demo docker-up clean

ROOT := $(shell pwd)
PY := $(ROOT)/.venv/bin/python

setup:
	bash scripts/setup.sh

run:
	bash scripts/run_local.sh

api:
	cd backend && CG_INLINE_WORKER=1 $(PY) -m uvicorn app.main:app --host 0.0.0.0 --port 8000

worker:
	cd backend && $(PY) -m app.worker

test:
	cd backend && $(PY) -m pytest tests -q

build:
	cd frontend && npm run build

migrate:
	cd backend && $(PY) -m app.cli migrate

# Example: make scan CHAIN=polygon ADDR=0xf4d55360aa80ee4982e91c7b015fbd37dcceff35 DEPTH=standard
scan:
	cd backend && $(PY) -m app.cli scan --chain $(CHAIN) --address $(ADDR) --depth $(or $(DEPTH),standard)

list:
	cd backend && $(PY) -m app.cli list

demo:
	bash scripts/demo.sh

docker-up:
	docker compose up --build

clean:
	rm -rf backend/__pycache__ backend/app/__pycache__ backend/app/*/__pycache__ backend/.pytest_cache
