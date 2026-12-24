# .copr/srpm.sh fills in the version and the commit.
%global commit none
%global debug_package %{nil}

Name:           podman-security-hook
Version:        0
Release:        1%{?dist}
Summary:        Podman hook that blocks images with known vulnerabilities

License:        Apache-2.0
URL:            https://github.com/axel7083/podman-security-hook
Source0:        %{name}-%{version}.tar.gz

ExclusiveArch:  x86_64 aarch64
BuildRequires:  golang >= 1.24
Requires:       podman

%description
A podman hook that scans an image with grype before a container starts, and
stops the container when the image has a vulnerability above a CVSS threshold.
Results are cached per image.

Installing the package does not enable the hook. Each user enables it with
"podman-security-hook install", or "sudo podman-security-hook install" for
rootful podman.

%prep
%autosetup

%build
export CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off
go build -trimpath -ldflags "-X main.version=%{version} -X main.commit=%{commit} -X main.packaged=true" \
    -o %{name} ./cmd/%{name}

%install
install -Dpm0755 %{name} %{buildroot}%{_bindir}/%{name}

%check
export CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off
go test ./...

%files
%license LICENSE
%doc README.md
%{_bindir}/%{name}
