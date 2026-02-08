"""LDAP and SMB connection management for GateKeeper."""

from __future__ import annotations

import ssl
from dataclasses import dataclass
from io import BytesIO

import ldap3
from ldap3 import NTLM, SASL, Connection, Server, Tls

from impacket.smbconnection import SMBConnection


@dataclass
class AuthConfig:
    """Authentication configuration."""
    domain: str
    username: str
    dc_ip: str
    password: str | None = None
    nthash: str | None = None
    use_kerberos: bool = False
    use_ldaps: bool = False

    @property
    def bind_user(self) -> str:
        """Format user for LDAP bind: DOMAIN\\user."""
        if "\\" in self.username or "@" in self.username:
            return self.username
        short_domain = self.domain.split(".")[0].upper()
        return f"{short_domain}\\{self.username}"

    @property
    def domain_dn(self) -> str:
        """Convert domain to base DN: corp.local -> DC=corp,DC=local."""
        return ",".join(f"DC={p}" for p in self.domain.split("."))


class LDAPConnection:
    """Manages LDAP connections to domain controllers."""

    def __init__(self, auth: AuthConfig):
        self.auth = auth
        self.conn: Connection | None = None

    def connect(self) -> Connection:
        """Establish LDAP connection with configured auth method."""
        port = 636 if self.auth.use_ldaps else 389
        use_ssl = self.auth.use_ldaps

        tls_config = None
        if use_ssl:
            tls_config = Tls(validate=ssl.CERT_NONE)

        server = Server(
            self.auth.dc_ip,
            port=port,
            use_ssl=use_ssl,
            tls=tls_config,
            get_info=ldap3.ALL,
        )

        if self.auth.use_kerberos:
            self.conn = Connection(
                server,
                authentication=SASL,
                sasl_mechanism="GSSAPI",
                auto_bind=True,
            )
        elif self.auth.nthash:
            ntlm_pass = f"aad3b435b51404eeaad3b435b51404ee:{self.auth.nthash}"
            self.conn = Connection(
                server,
                user=self.auth.bind_user,
                password=ntlm_pass,
                authentication=NTLM,
                auto_bind=True,
            )
        else:
            self.conn = Connection(
                server,
                user=self.auth.bind_user,
                password=self.auth.password,
                authentication=NTLM,
                auto_bind=True,
            )

        return self.conn

    def search(
        self,
        search_base: str,
        search_filter: str,
        attributes: list[str] | str = ldap3.ALL_ATTRIBUTES,
        search_scope: str = ldap3.SUBTREE,
    ) -> list:
        """Perform an LDAP search and return entries."""
        if not self.conn:
            raise RuntimeError("Not connected. Call connect() first.")

        self.conn.search(
            search_base=search_base,
            search_filter=search_filter,
            search_scope=search_scope,
            attributes=attributes,
        )
        return self.conn.entries

    def close(self):
        """Close the LDAP connection."""
        if self.conn:
            self.conn.unbind()
            self.conn = None

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *args):
        self.close()


class SMBClient:
    """SMB client for reading files from SYSVOL via impacket."""

    def __init__(self, auth: AuthConfig):
        self.auth = auth
        self.smb: SMBConnection | None = None

    def connect(self):
        """Establish SMB connection to the domain controller."""
        self.smb = SMBConnection(self.auth.dc_ip, self.auth.dc_ip, sess_port=445)

        if self.auth.use_kerberos:
            self.smb.kerberosLogin(
                self.auth.username,
                self.auth.password or "",
                self.auth.domain,
            )
        elif self.auth.nthash:
            self.smb.login(
                self.auth.username,
                "",
                self.auth.domain,
                lmhash="aad3b435b51404eeaad3b435b51404ee",
                nthash=self.auth.nthash,
            )
        else:
            self.smb.login(
                self.auth.username,
                self.auth.password or "",
                self.auth.domain,
            )

    def read_file(self, share: str, path: str) -> bytes:
        """Read a file from a share.

        Args:
            share: Share name (e.g. "SYSVOL")
            path: File path within the share (backslash-separated)

        Returns:
            File contents as bytes
        """
        if not self.smb:
            raise RuntimeError("Not connected. Call connect() first.")

        buf = BytesIO()
        self.smb.getFile(share, path, buf.write)
        return buf.getvalue()

    def list_path(self, share: str, path: str) -> list:
        """List files in a directory on a share."""
        if not self.smb:
            raise RuntimeError("Not connected. Call connect() first.")

        return self.smb.listPath(share, path)

    def close(self):
        """Disconnect from SMB."""
        if self.smb:
            self.smb.close()
            self.smb = None

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *args):
        self.close()
