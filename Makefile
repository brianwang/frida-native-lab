.PHONY: all target demo test clean

all: target

target:
	$(MAKE) -C target

demo: target
	python -m flab demo

test: target
	python -m pytest -v

clean:
	$(MAKE) -C target clean
	rm -rf .pytest_cache report.md
