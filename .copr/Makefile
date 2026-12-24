# COPR's "make srpm": it gives `outdir`, and a Fedora with none of the tools.
outdir ?= $(CURDIR)/dist
tools := git rpmbuild

.PHONY: srpm
srpm:
	for tool in $(tools); do command -v $$tool || missing=1; done >/dev/null; \
		[ -z "$$missing" ] || dnf install -y git-core rpm-build
	bash .copr/srpm.sh "$(outdir)"
