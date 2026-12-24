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
BuildRequires:  systemd-rpm-macros
Requires:       podman
%{?systemd_requires}

%description
A podman hook that scans an image with grype before a container starts, and
stops the container when the image has a vulnerability above a CVSS threshold.
Results are cached per image.

Installing the package enables the hook for every user of the machine, and
starts downloading the vulnerability DB in the background (about 4 GB on disk).

%prep
%autosetup

%build
export CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off
go build -trimpath -ldflags "-X main.version=%{version} -X main.commit=%{commit} -X main.packaged=true -X github.com/axel7083/podman-security-hook/internal/config.DefaultDB=%{_sharedstatedir}/%{name}/db" \
    -o %{name} ./cmd/%{name}

%install
install -Dpm0755 %{name} %{buildroot}%{_bindir}/%{name}
cd rpm/files
install -Dpm0644 %{name}.json -t %{buildroot}%{_datadir}/%{name}/hooks.d
# In /etc because podman 5 doesn't read drop-ins from /usr/share.
install -Dpm0644 50-%{name}.conf -t %{buildroot}%{_sysconfdir}/containers/containers.conf.d
install -Dpm0644 %{name}-db.service %{name}-db.timer -t %{buildroot}%{_unitdir}
install -Dpm0644 90-%{name}.preset -t %{buildroot}%{_presetdir}
install -d %{buildroot}%{_sysconfdir}/%{name} %{buildroot}%{_sharedstatedir}/%{name}

%check
export CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off
go test ./...

%post
%systemd_post %{name}-db.timer

%posttrans
# In the background: the first download takes minutes.
if [ -d /run/systemd/system ] && systemctl -q is-enabled %{name}-db.timer; then
    systemctl daemon-reload || :
    systemctl start --no-block %{name}-db.timer %{name}-db.service || :
fi

%preun
%systemd_preun %{name}-db.timer %{name}-db.service

%postun
%systemd_postun %{name}-db.timer
if [ "$1" = 0 ]; then
    rm -rf %{_sharedstatedir}/%{name}
fi

%files
%license LICENSE
%doc README.md
%{_bindir}/%{name}
%{_datadir}/%{name}/
%config(noreplace) %{_sysconfdir}/containers/containers.conf.d/50-%{name}.conf
%dir %{_sysconfdir}/%{name}
%dir %{_sharedstatedir}/%{name}
%{_unitdir}/%{name}-db.service
%{_unitdir}/%{name}-db.timer
%{_presetdir}/90-%{name}.preset
