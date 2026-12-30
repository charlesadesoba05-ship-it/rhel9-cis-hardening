# Common commands. Run "make help" to see them.
PLAYBOOK ?= site.yml
LIMIT    ?= all

.PHONY: help deps audit apply lint test

help:
	@echo "make deps    install the Ansible collections this role needs"
	@echo "make audit   check mode run, nothing changes, writes a report"
	@echo "make apply   apply the hardening and write a report"
	@echo "make lint    yamllint + ansible-lint"
	@echo "make test    test the report plugin on this machine"
	@echo "Use LIMIT=web01 to target one host."

deps:
	ansible-galaxy collection install -r requirements.yml

audit:
	ansible-playbook $(PLAYBOOK) --limit $(LIMIT) --check --diff

apply:
	ansible-playbook $(PLAYBOOK) --limit $(LIMIT) --diff

lint:
	yamllint .
	ansible-lint

test:
	bash tests/run_report_test.sh
