#!/usr/bin/env python3

from __future__ import annotations
import re
import datetime
import http.client
import ipaddress
import os
import pathlib
import secrets
import ssl
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import docker
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
import websocket
import yaml
import json
import logging

logger = logging.getLogger(__name__)

CALL_TIMEOUT = 60.0
JOB_TIMEOUT = 300.0
RESTART_TIMEOUT = 60.0
RESTART_DELAY = 3
RESTART_GRACE_SECONDS = RESTART_DELAY + 1
RECONNECT_INTERVAL = 3.0
DEFAULT_MIN_VALIDITY_DAYS = 65
TAILSCALE_TIMEOUT = 180


@dataclass(frozen=True)
class Config:
    api_base_url: str
    api_key: str
    hostname: str
    tailscale_container_name_pattern: str
    certificate_name_prefix: str = "tailscale-ui"
    verify_ssl: bool = False
    min_validity_days: int = DEFAULT_MIN_VALIDITY_DAYS

    def __post_init__(self) -> None:
        if type(self.min_validity_days) is not int or self.min_validity_days <= 0:
            raise ValueError("min_validity_days must be a positive integer.")


def load_config(config_path: str | Path) -> Config:
    config_path = Path(config_path)

    with open(config_path, "rt", encoding="utf-8") as f:
        if config_path.suffix.lower() == ".json":
            raw = json.load(f) or {}
        elif config_path.suffix.lower() in {".yaml", ".yml"}:
            raw = yaml.safe_load(f) or {}
        else:
            raise ValueError("Config file must be .json, .yaml, or .yml")

    required = [
        "api_key",
        "hostname",
    ]
    missing = [key for key in required if not raw.get(key)]
    if missing:
        raise ValueError(f"Missing required config keys: {', '.join(missing)}")

    return Config(
        api_base_url=raw.get("api_base_url", "https://127.0.0.1/api/v2.0").rstrip("/"),
        api_key=raw["api_key"],
        hostname=raw["hostname"],
        tailscale_container_name_pattern=raw.get("tailscale_container_name_pattern", "tailscale"),
        certificate_name_prefix=raw.get("certificate_name_prefix", "tailscale-ui"),
        verify_ssl=bool(raw.get("verify_ssl", False)),
        min_validity_days=raw.get("min_validity_days", DEFAULT_MIN_VALIDITY_DAYS),
    )


class APIError(RuntimeError):
    """Safe-to-log failure; never includes server payloads or credentials."""


class TransportError(APIError):
    pass


def websocket_url(api_base_url: str) -> str:
    """Accept existing REST configuration without making any REST requests."""
    try:
        parsed = urlsplit(api_base_url)
        schemes = {"http": "ws", "https": "wss", "ws": "ws", "wss": "wss"}
        if (parsed.scheme not in schemes or not parsed.hostname or parsed.username
                or parsed.password or parsed.query or parsed.fragment):
            raise ValueError
        # Validate the port without reconstructing netloc (which preserves IPv6).
        parsed.port
        if parsed.scheme in {"http", "ws"}:
            try:
                if not ipaddress.ip_address(parsed.hostname).is_loopback:
                    raise ValueError
            except ValueError:
                if parsed.hostname.lower() != "localhost":
                    raise ValueError
        path = parsed.path.rstrip("/")
        if path.endswith("/websocket"):
            raise ValueError
        if path.endswith("/api/v2.0"):
            path = path[:-len("/api/v2.0")] + "/api/current"
        elif not re.search(r"/api/(current|v\d+\.\d+(?:\.\d+)*)$", path):
            path += "/api/current"
        return urlunsplit((schemes[parsed.scheme], parsed.netloc, path, "", ""))
    except (ValueError, TypeError):
        raise APIError("Invalid api_base_url; use an HTTPS/WSS URL (or loopback HTTP/WS URL).") from None


class TrueNASClient:
    """One synchronous, authenticated JSON-RPC session; never replays calls."""

    def __init__(self, config: Config):
        self.url = websocket_url(config.api_base_url)
        self._api_key = config.api_key
        self._verify_ssl = config.verify_ssl
        self._socket = None
        self._request_id = 0

    def connect(self, timeout: float = CALL_TIMEOUT) -> TrueNASClient:
        self.close()
        deadline = time.monotonic() + timeout
        sslopt = {"cert_reqs": ssl.CERT_REQUIRED, "check_hostname": True}
        if not self._verify_ssl:
            sslopt = {"cert_reqs": ssl.CERT_NONE, "check_hostname": False}
        try:
            self._socket = websocket.create_connection(
                self.url, timeout=timeout, sslopt=sslopt, suppress_origin=True,
                redirect_limit=0,
            )
        except Exception:
            raise TransportError("WebSocket connection failed; check the address, TLS settings, and TrueNAS 25.04+ support.") from None
        try:
            if self.call("auth.login_with_api_key", self._api_key,
                         timeout=max(0, deadline - time.monotonic())) is not True:
                raise APIError("TrueNAS API key authentication failed.")
        except Exception:
            self.close()
            raise
        return self

    def close(self) -> None:
        sock, self._socket = self._socket, None
        if sock is not None:
            try:
                sock.close(timeout=0)
            except Exception:
                pass
            finally:
                # Receiving a server close frame marks websocket-client as
                # disconnected, so close() alone may leave its TCP socket open.
                sock.shutdown()

    def __enter__(self) -> TrueNASClient:
        return self.connect()

    def __exit__(self, *args: Any) -> None:
        self.close()

    def call(self, method: str, *params: Any, timeout: float = CALL_TIMEOUT) -> Any:
        if self._socket is None:
            raise TransportError("WebSocket session is not connected.")
        deadline = time.monotonic() + timeout
        self._request_id += 1
        request_id = self._request_id
        try:
            if timeout <= 0:
                raise TimeoutError
            self._socket.settimeout(timeout)
            self._socket.send(json.dumps({
                "jsonrpc": "2.0", "id": request_id, "method": method, "params": list(params),
            }))
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError
                self._socket.settimeout(remaining)
                raw = self._socket.recv()
                if not raw:
                    raise ConnectionError
                response = json.loads(raw)
                if not isinstance(response, dict) or response.get("jsonrpc") != "2.0":
                    raise ValueError
                # Notifications and unrelated responses do not reset the deadline.
                if "id" not in response or response["id"] != request_id:
                    continue
                if "error" in response:
                    error = response["error"]
                    code = error.get("code") if isinstance(error, dict) else None
                    code_text = f" (code {code})" if type(code) is int else ""
                    raise APIError(f"TrueNAS {method} failed{code_text}; check the server logs for details.")
                if "result" not in response:
                    raise ValueError
                return response["result"]
        except APIError:
            raise
        except (TimeoutError, websocket.WebSocketTimeoutException):
            self.close()
            raise TransportError(f"TrueNAS {method} timed out; the request was not retried.") from None
        except (ValueError, TypeError):
            self.close()
            raise APIError(f"Invalid JSON-RPC response to {method}.") from None
        except Exception:
            self.close()
            raise TransportError(f"Connection lost during {method}; the request was not retried.") from None

    def call_job(self, method: str, *params: Any, timeout: float = JOB_TIMEOUT) -> Any:
        deadline = time.monotonic() + timeout
        result = self.call(method, *params, timeout=timeout)
        # New-style JSON-RPC jobs return the completed result. Older servers may
        # return a job ID. bool is deliberately excluded (certificate.delete).
        if type(result) is not int:
            return result
        job_id = result
        while time.monotonic() < deadline:
            jobs = self.call("core.get_jobs", [["id", "=", job_id]],
                             timeout=min(CALL_TIMEOUT, deadline - time.monotonic()))
            if (not isinstance(jobs, list) or len(jobs) != 1
                    or not isinstance(jobs[0], dict) or jobs[0].get("id") != job_id):
                raise APIError(f"Unable to find the job for {method}; the request was not retried.")
            job = jobs[0]
            if job.get("state") == "SUCCESS":
                return job.get("result")
            if job.get("state") in {"FAILED", "ABORTED"}:
                raise APIError(f"TrueNAS {method} job failed or was aborted; check the server logs.")
            time.sleep(min(1.0, max(0, deadline - time.monotonic())))
        raise APIError(f"TrueNAS {method} job timed out; the request was not retried.")

    def peer_certificate(self) -> bytes:
        try:
            return self._socket.sock.getpeercert(binary_form=True)
        except Exception:
            raise APIError("Unable to verify the certificate served by the restarted UI.") from None

    def wait_for_disconnect(self, deadline: float) -> None:
        """Plain WS has no new TLS leaf to prove the old server stopped."""
        try:
            while (remaining := deadline - time.monotonic()) > 0:
                self._socket.settimeout(remaining)
                opcode, _ = self._socket.recv_data(control_frame=True)
                if opcode == websocket.ABNF.OPCODE_CLOSE:
                    return
        except (websocket.WebSocketConnectionClosedException, ConnectionError):
            return
        except (websocket.WebSocketTimeoutException, TimeoutError):
            pass
        raise APIError("UI did not disconnect after restart; the previous certificate was retained.")


def get_ui_settings(client: TrueNASClient, *, timeout: float = CALL_TIMEOUT) -> tuple[int | None, int]:
    """Return the selected ID and HTTPS port, preserving the public port for WSS proxies."""
    settings = client.call("system.general.config", timeout=timeout)
    if not isinstance(settings, dict) or "ui_certificate" not in settings:
        raise APIError("TrueNAS returned invalid UI certificate settings.")
    endpoint = urlsplit(client.url)
    https_port = (endpoint.port or 443) if endpoint.scheme == "wss" else settings.get("ui_httpsport")
    if type(https_port) is not int or not 1 <= https_port <= 65535:
        raise APIError("Cannot verify the UI without a valid TrueNAS HTTPS port.")
    certificate = settings["ui_certificate"]
    if certificate is None:
        return None, https_port
    cert_id = certificate.get("id") if isinstance(certificate, dict) else certificate
    if type(cert_id) is not int or cert_id <= 0:
        raise APIError("TrueNAS returned an invalid UI certificate ID.")
    return cert_id, https_port


def find_tailscale_container(client: docker.DockerClient, name_pattern: str) -> docker.models.containers.Container:
    containers = client.containers.list(all=True)
    for container in containers:
        image = container.image.tags[0] if container.image.tags else ""
        name = container.name or ""

        if "tailscale" in image.lower() and re.search(name_pattern, name, re.IGNORECASE):
            return container

        if "ghcr.io/tailscale/tailscale" in image.lower():
            return container

    raise RuntimeError(
        "Could not find a Tailscale container. "
        "Check tailscale_container_name_pattern in config."
    )


def generate_tailscale_cert(
    container: docker.models.containers.Container,
    hostname: str,
    min_validity_days: int = DEFAULT_MIN_VALIDITY_DAYS,
) -> tuple[str, str]:
    """
    Create the certificate inside the container, then read the generated files
    back into Python strings. Always clean up the temp directory afterward.
    """
    tmp_dir = f"/tmp/tailscale-cert-{secrets.token_hex(12)}"
    cert_path = f"{tmp_dir}/cert.pem"
    key_path = f"{tmp_dir}/key.pem"

    try:
        # Pass the hostname as an argument, never as shell code. Bound the CLI
        # inside the container because Docker exec can wait indefinitely.
        create_command = [
            "sh", "-c",
            f'umask 077; mkdir {tmp_dir} && exec "$@"',
            "sh", "timeout", "-s", "KILL", str(TAILSCALE_TIMEOUT),
            "tailscale", "cert", f"--min-validity={min_validity_days * 24}h",
            "--cert-file", cert_path, "--key-file", key_path, hostname,
        ]
        exit_code, _ = container.exec_run(create_command, stdout=True, stderr=True)

        if exit_code in (124, 137):
            raise APIError("tailscale cert timed out or was killed; the request was not retried.")
        if exit_code != 0:
            raise APIError("tailscale cert failed; check timeout, --min-validity support and container logs.")

        read_cert_command = ["cat", cert_path]
        read_key_command = ["cat", key_path]

        cert_exit_code, cert_output = container.exec_run(read_cert_command, stdout=True, stderr=True)
        key_exit_code, key_output = container.exec_run(read_key_command, stdout=True, stderr=True)

        if cert_exit_code != 0:
            raise APIError("Failed to read the generated certificate file.")
        if key_exit_code != 0:
            raise APIError("Failed to read the generated private key file.")

        return cert_output.decode("ascii"), key_output.decode("ascii")
    finally:
        cleanup_status, _ = container.exec_run(["rm", "-rf", tmp_dir])
        if cleanup_status != 0:
            raise APIError("Failed to remove temporary Tailscale certificate files.")


def find_certificate(
    client: TrueNASClient,
    field: str,
    value: str | int,
) -> dict[str, Any] | None:
    certificates = client.call("certificate.query", [[field, "=", value]])
    if not isinstance(certificates, list) or any(not isinstance(cert, dict) for cert in certificates):
        raise APIError("TrueNAS returned an invalid certificate list.")
    matches = [cert for cert in certificates if cert.get(field) == value]
    if len(matches) > 1:
        raise APIError("TrueNAS returned ambiguous certificate records.")
    return matches[0] if matches else None


def create_certificate(
    client: TrueNASClient,
    cert_name: str,
    certificate: str,
    private_key: str,
) -> dict[str, Any]:
    payload = {
        "name": cert_name,
        "privatekey": private_key,
        "certificate": certificate,
        "create_type": "CERTIFICATE_CREATE_IMPORTED",
    }
    result = client.call_job("certificate.create", payload)
    if not isinstance(result, dict):
        raise APIError("TrueNAS certificate import did not return a certificate record.")
    return result


def certificate_leaf(certificate: str) -> x509.Certificate:
    """Only the first certificate identifies the leaf in a PEM chain."""
    if not isinstance(certificate, str):
        raise APIError("Missing PEM certificate.")
    try:
        return x509.load_pem_x509_certificate(certificate.encode("ascii"))
    except ValueError:
        raise APIError("Invalid PEM certificate.") from None


def matches_hostname(leaf: x509.Certificate, hostname: str) -> bool:
    try:
        names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return False
    return any(name.lower() == hostname.lower() for name in names.get_values_for_type(x509.DNSName))


def validate_candidate(config: Config, certificate: str, private_key: str) -> x509.Certificate:
    leaf = certificate_leaf(certificate)
    now = datetime.datetime.now(datetime.timezone.utc)
    if leaf.not_valid_before_utc > now or leaf.not_valid_after_utc <= now:
        raise APIError("Tailscale certificate is not currently valid.")
    if leaf.not_valid_after_utc - now < datetime.timedelta(days=config.min_validity_days):
        raise APIError("Tailscale certificate has less than min_validity_days remaining.")
    if not matches_hostname(leaf, config.hostname):
        raise APIError("Tailscale certificate DNS names do not include the configured hostname.")
    try:
        key = serialization.load_pem_private_key(private_key.encode("ascii"), password=None)
        public_format = (serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        if key.public_key().public_bytes(*public_format) != leaf.public_key().public_bytes(*public_format):
            raise ValueError
    except (ValueError, TypeError, UnsupportedAlgorithm):
        raise APIError("Tailscale private key is invalid or does not match the certificate.") from None
    return leaf


def import_or_reuse_certificate(
    client: TrueNASClient, cert_name: str, certificate: str, private_key: str, candidate: x509.Certificate,
) -> int:
    record = find_certificate(client, "name", cert_name)
    if record is not None and certificate_leaf(record.get("certificate")) != candidate:
        cert_name += "-" + candidate.fingerprint(hashes.SHA256()).hex()[:12]
        record = find_certificate(client, "name", cert_name)
    if record is None:
        logger.info("Creating certificate in TrueNAS: %s", cert_name)
        record = create_certificate(client, cert_name, certificate, private_key)

    cert_id = record.get("id")
    if type(cert_id) is not int or cert_id <= 0:
        raise APIError("TrueNAS returned an invalid certificate ID after import or lookup.")
    if record.get("name") != cert_name or certificate_leaf(record.get("certificate")) != candidate:
        raise APIError("TrueNAS certificate record does not match the requested name and leaf.")
    stored = find_certificate(client, "id", cert_id)
    if stored is None or certificate_leaf(stored.get("certificate")) != candidate:
        raise APIError("Stored certificate does not match the validated Tailscale leaf.")
    return cert_id


def ui_page_ready(config: Config, expected_der: bytes, https_port: int, deadline: float) -> bool:
    """Verify the leaf and complete UI page over HTTPS, even for loopback WS sessions."""
    endpoint = urlsplit(websocket_url(config.api_base_url))
    prefix = endpoint.path.rsplit("/api/", 1)[0] if endpoint.scheme == "wss" else ""
    timeout = min(5.0, deadline - time.monotonic())
    if timeout <= 0:
        return False
    if config.verify_ssl:
        bundle = os.environ.get("WEBSOCKET_CLIENT_CA_BUNDLE")
        if bundle and os.path.isdir(bundle):
            context = ssl.create_default_context(capath=bundle)
        else:
            context = ssl.create_default_context(cafile=bundle or None)
    else:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    connection = http.client.HTTPSConnection(endpoint.hostname, https_port, timeout=timeout, context=context)
    try:
        connection.connect()
        if connection.sock.getpeercert(binary_form=True) != expected_der:
            return False
        socket = connection.sock
        socket.settimeout(min(timeout, max(0, deadline - time.monotonic())))
        connection.request("GET", prefix + "/ui/", headers={"Cache-Control": "no-cache"})
        with connection.getresponse() as response:
            if response.status != 200 or response.headers.get_content_type() != "text/html":
                return False
            # A close-delimited body cannot distinguish a complete page from a dropped connection.
            declared_length = response.length
            if not response.chunked and declared_length is None:
                return False
            # read1() can return EOF before Content-Length. For chunked bodies it
            # consumes the final chunk or raises IncompleteRead on premature EOF.
            page = bytearray()
            while not response.isclosed():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                socket.settimeout(min(timeout, remaining))
                chunk = response.read1(8192)
                if not chunk:
                    break
                page.extend(chunk)
                if len(page) > 128 * 1024:
                    return False
            return (time.monotonic() < deadline
                    and (response.chunked or len(page) == declared_length)
                    and b"<ix-root" in page and b"</ix-root>" in page and b"</html>" in page)
    except (OSError, http.client.HTTPException):
        return False
    finally:
        connection.close()


def reconnect_after_restart(
    config: Config,
    cert_id: int,
    expected_der: bytes,
    deadline: float,
) -> TrueNASClient:
    time.sleep(min(RESTART_GRACE_SECONDS, max(0, deadline - time.monotonic())))
    while time.monotonic() < deadline:
        client = TrueNASClient(config)
        try:
            client.connect(timeout=min(10.0, deadline - time.monotonic()))
            active_id, https_port = get_ui_settings(client, timeout=max(0, deadline - time.monotonic()))
            if (active_id == cert_id
                    and (client.url.startswith("ws://") or client.peer_certificate() == expected_der)
                    and client.call("system.state", timeout=deadline - time.monotonic()) == "READY"
                    and ui_page_ready(config, expected_der, https_port, deadline)):
                logger.info("UI restart verified. TrueNAS is ready and the UI page is responding.")
                return client
        except TransportError:
            # Only reconnection and read-only verification are retried.
            pass
        except Exception:
            client.close()
            raise
        client.close()
        time.sleep(min(RECONNECT_INTERVAL, max(0, deadline - time.monotonic())))
    raise APIError("UI restart verification timed out; the previous certificate was retained.")


def discover_config_path() -> Path:
    config_path = os.environ.get(
        "TRUENAS_CERT_CONFIG",
        pathlib.Path(__file__).parent / ".config.yaml"
    )
    config_path = Path(config_path)

    if not config_path.exists():
        yaml_path = config_path.with_suffix(".yaml")
        yml_path = config_path.with_suffix(".yml")
        json_path = config_path.with_suffix(".json")

        if yaml_path.exists():
            config_path = yaml_path
        elif yml_path.exists():
            config_path = yml_path
        elif json_path.exists():
            config_path = json_path

    return config_path


def renew_certificate(config: Config) -> None:
    cert_name = f"{config.certificate_name_prefix}-{datetime.datetime.now().strftime('%Y%m%d')}"
    logger.info("Checking TrueNAS WebSocket connectivity...")
    with TrueNASClient(config) as client:
        if client.call("system.state") != "READY":
            raise APIError("TrueNAS is not ready for certificate renewal.")

        docker_client = docker.from_env()
        try:
            container = find_tailscale_container(docker_client, config.tailscale_container_name_pattern)
            logger.info("Using Tailscale container: %s", container.name)
            logger.info("Generating certificate via tailscale cert...")
            certificate, private_key = generate_tailscale_cert(container, config.hostname, config.min_validity_days)
        finally:
            docker_client.close()

        candidate = validate_candidate(config, certificate, private_key)
        logger.info("Candidate SHA-256=%s expires=%s", candidate.fingerprint(hashes.SHA256()).hex(),
                    candidate.not_valid_after_utc.isoformat())
        expected_der = candidate.public_bytes(serialization.Encoding.DER)
        previous_ui_cert_id, https_port = get_ui_settings(client)
        if previous_ui_cert_id is not None:
            previous = find_certificate(client, "id", previous_ui_cert_id)
            if previous is None:
                raise APIError("Unable to find the selected UI certificate.")
            active = certificate_leaf(previous.get("certificate"))
            if client.url.startswith("wss://") and client.peer_certificate() != active.public_bytes(serialization.Encoding.DER):
                raise APIError("The UI is not serving the selected certificate; inspect before retrying.")
            if active == candidate:
                if not ui_page_ready(config, expected_der, https_port, time.monotonic() + CALL_TIMEOUT):
                    raise APIError("Unable to verify the selected certificate and UI page over HTTPS.")
                logger.info("Validated certificate is already active. No changes needed.")
                return
            # A long-lived default certificate for another host should not prevent first setup.
            if matches_hostname(active, config.hostname) and candidate.not_valid_after_utc <= active.not_valid_after_utc:
                raise APIError("Tailscale certificate does not extend the selected certificate's expiry.")

        cert_id = import_or_reuse_certificate(client, cert_name, certificate, private_key, candidate)
        if cert_id == previous_ui_cert_id or get_ui_settings(client) != (previous_ui_cert_id, https_port):
            raise APIError("UI settings changed during renewal; inspect before retrying.")

        logger.info("Setting UI certificate to id=%s", cert_id)
        client.call("system.general.update", {"ui_certificate": cert_id})
        logger.info("Restarting TrueNAS UI...")
        client.call("system.general.ui_restart", RESTART_DELAY)
        deadline = time.monotonic() + RESTART_TIMEOUT
        if client.url.startswith("ws://"):
            client.wait_for_disconnect(deadline)

    client = reconnect_after_restart(config, cert_id, expected_der, deadline)
    try:
        if previous_ui_cert_id and previous_ui_cert_id != cert_id:
            try:
                logger.info("Deleting previous UI certificate id=%s", previous_ui_cert_id)
                if client.call_job("certificate.delete", previous_ui_cert_id, False) is not True:
                    raise APIError("TrueNAS did not confirm certificate deletion.")
            except APIError as exc:
                logger.info("Skipping delete for previous UI cert id=%s: %s", previous_ui_cert_id, exc)
        else:
            logger.info("No previous UI certificate to delete, or it is the same as the new one.")
    finally:
        client.close()
    logger.info("Done.")


def main() -> None:
    try:
        renew_certificate(load_config(discover_config_path()))
    except APIError as exc:
        logger.error("%s", exc)
        raise SystemExit(1) from None
    except Exception:
        # YAML parsing and Docker exceptions can contain configuration or key
        # material. Do not print arbitrary exception payloads or tracebacks.
        logger.error("Certificate renewal failed; check the configuration, Docker, and Tailscale container.")
        raise SystemExit(1) from None


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    main()
