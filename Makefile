.PHONY: run test bench docker-build docker-run docker-test

run:
	pip install -r requirements.txt && python run.py

test:
	pip install -r requirements-dev.txt && pytest

bench:
	python scripts/benchmark.py 5000

docker-build:
	docker build -t voxguard .

docker-run: docker-build
	docker run --rm -p 8000:8000 -v voxguard_data:/data voxguard

docker-test: docker-build
	docker run --rm -v "$(PWD)/requirements-dev.txt:/srv/requirements-dev.txt:ro" voxguard sh -c "pip install --no-cache-dir -q -r requirements-dev.txt && pytest -v"
