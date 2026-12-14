.PHONY: install test check layer convert purple

install:
	pip install -r requirements.txt

test:
	pytest -v

check:
	sigma check detections/sigma

layer:
	python scripts/gen_navigator_layer.py

# Convert Sigma rules to Elasticsearch Lucene queries (Winlogbeat / ECS field names).
# Verify the pipeline name with: sigma list pipelines
convert:
	sigma convert -t lucene -p ecs_windows detections/sigma/windows -o detections/converted/windows_lucene.txt

# Evaluate Atomic Red Team runs against Elasticsearch
# (run purple-team/run_atomics.ps1 on the Windows VM first)
purple:
	python purple-team/run_tests.py --es http://192.168.56.10:9200 --runs purple-team/results/atomic_runs.json
