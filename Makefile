.PHONY: install test parity parity-real demo train export-kan gen-feature-order lint clean
install:
	pip install -r requirements-dev.txt
test:
	PYTHONPATH=. pytest tests/ -q
parity:
	PYTHONPATH=. python scripts/run_parity.py --self-test
parity-real:
	PYTHONPATH=. python scripts/make_sample_capture.py
	PYTHONPATH=. python scripts/run_parity.py --pcap attack_lab/sample.pcap --conn-log attack_lab/sample_conn.log --detector lightgbm --model data/binary_lightgbm.joblib
demo:
	PYTHONPATH=. python scripts/demo_offline.py --detector lightgbm --model data/binary_lightgbm.joblib
train:
	PYTHONPATH=. python scripts/train_example.py
export-kan:
	PYTHONPATH=. python scripts/export_kan.py
gen-feature-order:
	PYTHONPATH=. python scripts/gen_feature_order.py
lint:
	ruff check sentineledge gateway
clean:
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
