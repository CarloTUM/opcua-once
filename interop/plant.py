"""An OPC UA server from another code base (asyncua, Python) for the interop run: python plant.py <port> [<pki dir>].
With a PKI directory it also offers every policy opcua-once takes, in both modes, with a certificate made there."""
import asyncio
import sys
from pathlib import Path

from asyncua import Server, ua, uamethod
from asyncua.crypto.cert_gen import setup_self_signed_certificate
from asyncua.crypto.permission_rules import PermissionRuleset
from cryptography.x509.oid import ExtendedKeyUsageOID

URI = "urn:opcua-once:interop:plant"


class Everyone(PermissionRuleset):
    """Anonymous may write over a secured endpoint too (asyncua's default there: only an admin)."""

    def check_validity(self, user, action_type_id, body):
        return True


@uamethod
def add(parent, lhs, rhs):
    return lhs + rhs


def describe(parent, steps, direction):
    # two outputs: a list of variants (a plain list from a @uamethod would be one output holding an array)
    return [ua.Variant(True, ua.VariantType.Boolean), ua.Variant(f"{direction.Value} {steps.Value}", ua.VariantType.String)]


async def main(port: int, pki: Path | None) -> None:
    server = Server()
    await server.init()
    server.set_endpoint(f"opc.tcp://127.0.0.1:{port}/")
    policies = [ua.SecurityPolicyType.NoSecurity]
    if pki:
        key, cert = pki / "key.pem", pki / "cert.der"
        await setup_self_signed_certificate(key, cert, URI, "127.0.0.1", [ExtendedKeyUsageOID.SERVER_AUTH], {"commonName": "asyncua interop plant"})
        await server.set_application_uri(URI)
        await server.load_certificate(str(cert))
        await server.load_private_key(str(key))
        policies += [getattr(ua.SecurityPolicyType, f"{p}_{m}") for p in ["Basic256Sha256", "Aes128Sha256RsaOaep", "Aes256Sha256RsaPss"] for m in ["Sign", "SignAndEncrypt"]]
        print(f"cert {cert}", flush=True)
    server.set_security_policy(policies, Everyone())
    ns = await server.register_namespace("urn:opcua-once:interop")
    line = await server.nodes.objects.add_object(ua.NodeId("Line1", ns), "Line1")
    for name, value, kind in [
        ("Speed", 12.5, ua.VariantType.Double),
        ("Count", 7, ua.VariantType.Int16),
        ("Total", 70000, ua.VariantType.UInt32),
        ("Level", 0.5, ua.VariantType.Float),
        ("Mode", "auto", ua.VariantType.String),
        ("Ready", False, ua.VariantType.Boolean),
        ("Temps", [20.5, 21.0, 19.75], ua.VariantType.Float),
    ]:
        node = await line.add_variable(ua.NodeId(f"Line1.{name}", ns), name, ua.Variant(value, kind))
        await node.set_writable()
    await line.add_variable(ua.NodeId("Line1.Locked", ns), "Locked", ua.Variant(1.0, ua.VariantType.Double))
    await line.add_method(ua.NodeId("Line1.Add", ns), "Add", add, [ua.VariantType.Int64, ua.VariantType.Int64], [ua.VariantType.Int64])
    await line.add_method(ua.NodeId("Line1.Move", ns), "Move", describe, [ua.VariantType.Int16, ua.VariantType.String], [ua.VariantType.Boolean, ua.VariantType.String])
    async with server:
        print(f"ready ns={ns}", flush=True)
        await asyncio.Event().wait()


asyncio.run(main(int(sys.argv[1]), Path(sys.argv[2]) if len(sys.argv) > 2 else None))
