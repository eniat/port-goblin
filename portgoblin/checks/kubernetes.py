"""Kubernetes API, kubelet and etcd: anonymous access (one GET /version each).

That a port is exposed is a separate finding, in analysis/external.py."""

from __future__ import annotations

import contextlib
import json

from portgoblin.checks.base import (
    CheckContext,
    DirectCheck,
    HttpResult,
    finding,
    hp,
    is_tls,
    product,
    service_name,
)
from portgoblin.core.models import Finding, Host, Port, Status


def _json(result: HttpResult) -> dict:
    data = None
    with contextlib.suppress(ValueError):
        data = json.loads(result.body)
    return data if isinstance(data, dict) else {}


class _VersionCheck(DirectCheck):
    """One GET /version, read by answer()."""

    title = ""
    tls_default = True  # these APIs use TLS unless nmap saw plain HTTP

    def answer(
        self, host: Host, port: Port, url: str, result: HttpResult
    ) -> tuple[Finding | None, str | None]:
        """A finding, or why the answer could not be used."""
        raise NotImplementedError

    def _ok(self, target: str, url: str, why: str) -> Finding:
        return finding(
            self.prefix,
            self.check_id,
            self.title,
            Status.OK,
            [target],
            why,
            reproduce=[f"curl -sk {url}"],
        )

    async def run(self, ctx: CheckContext, host: Host, ports: list[Port]) -> list[Finding]:
        out: list[Finding] = []
        for port in ports:
            target = hp(host, port)
            plain = service_name(port) == "http" and not is_tls(port)
            tls = is_tls(port) or (self.tls_default and not plain)
            url = f"{'https' if tls else 'http'}://{target}/version"
            result = await ctx.http_get(self.check_id, target, url)
            if result.error or result.status is None:
                out.append(self.not_assessed(host, [port], f"no HTTP answer ({result.error})"))
                continue
            if result.status == 401:
                out.append(self._ok(target, url, "Access was refused (HTTP 401)."))
                continue
            found, reason = self.answer(host, port, url, result)
            out.append(found or self.not_assessed(host, [port], reason or "answer not recognised"))
        return out


class KubernetesApiAnonymous(_VersionCheck):
    check_id = "kubernetes-api"
    prefix = "K8S"
    name = "Kubernetes API anonymous access"
    title = "Kubernetes API answers anonymous requests"

    def matches(self, port: Port) -> bool:
        return port.portid == 6443 or "kubernetes" in product(port)

    def answer(self, host, port, url, result):
        target = hp(host, port)
        data = _json(result)
        if result.status == 403 and data.get("kind") == "Status":
            return self._ok(target, url, "Anonymous access was refused (HTTP 403)."), None
        if result.status != 200 or "gitVersion" not in data:
            return None, f"not a Kubernetes answer (HTTP {result.status})"
        return (
            finding(
                self.prefix,
                self.check_id,
                self.title,
                Status.LOW,
                [target],
                "Anonymous requests are on, and the version is given to anyone. Kubernetes allows "
                "/version by default, so this does not show that anything else can be read.",
                observed=f"{target}: Kubernetes {data['gitVersion']} answered /version without "
                "credentials",
                fix="Set --anonymous-auth=false on the API server if nothing needs it, and check "
                "which roles are bound to system:anonymous and system:unauthenticated.",
                reproduce=[f"curl -sk {url}"],
                manual=[
                    "List what anonymous users may do: kubectl --insecure-skip-tls-verify "
                    f"--server https://{target} auth can-i --list"
                ],
            ),
            None,
        )


class KubeletAnonymous(_VersionCheck):
    """The kubelet has no /version page. It refuses an anonymous request with 401 or 403 before
    it looks for the page, so a 404 means the request was let through."""

    check_id = "kubelet"
    prefix = "K8S"
    name = "Kubelet anonymous access"
    title = "Kubelet may allow anonymous access"

    def matches(self, port: Port) -> bool:
        return port.portid in (10250, 10255) or "kubelet" in product(port)

    def answer(self, host, port, url, result):
        target = hp(host, port)
        if result.status == 403:
            return self._ok(target, url, "Anonymous access was refused (HTTP 403)."), None
        if result.status != 404:
            return None, f"not a kubelet answer (HTTP {result.status})"
        pods = url.removesuffix("version") + "pods"
        return (
            finding(
                self.prefix,
                self.check_id,
                self.title,
                Status.MANUAL_CHECK,
                [target],
                "A kubelet that wants credentials answers 401 or 403. This one answered 404, so "
                "it probably lets anyone in. Anonymous access to the kubelet lists every pod on "
                "the node and usually allows commands to be run in them.",
                observed=f"{target}: GET /version without credentials gave HTTP 404, not 401 or "
                "403",
                fix="Set authentication.anonymous.enabled: false and authorization.mode: Webhook "
                "in the kubelet configuration, and turn the read-only port 10255 off.",
                reproduce=[f"curl -sk {pods}"],
                manual=["Confirm it: a list of pods without credentials means access is open."],
            ),
            None,
        )


class EtcdAnonymous(_VersionCheck):
    check_id = "etcd"
    prefix = "K8S"
    name = "etcd anonymous access"
    title = "etcd answers without a client certificate"

    def matches(self, port: Port) -> bool:
        return port.portid == 2379 or service_name(port) == "etcd" or "etcd" in product(port)

    def answer(self, host, port, url, result):
        target = hp(host, port)
        data = _json(result)
        if result.status != 200 or "etcdserver" not in data:
            return None, f"not an etcd answer (HTTP {result.status})"
        return (
            finding(
                self.prefix,
                self.check_id,
                self.title,
                Status.HIGH,
                [target],
                "etcd holds a cluster's state, including Kubernetes secrets. It does not ask for "
                "a client certificate, so unless its own user accounts are turned on, anyone can "
                "read and change every key.",
                observed=f"{target}: etcd {data['etcdserver']} answered /version without a "
                "client certificate",
                fix="Turn on client certificate authentication (--client-cert-auth and "
                "--trusted-ca-file) and allow only the API servers at the firewall.",
                reproduce=[f"curl -sk {url}"],
                manual=[
                    "Confirm with the client before reading any key. "
                    f"etcdctl --endpoints={url.removesuffix('/version')} auth status shows "
                    "whether accounts are on."
                ],
            ),
            None,
        )
