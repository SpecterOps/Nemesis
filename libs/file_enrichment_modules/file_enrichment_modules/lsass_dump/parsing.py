"""Parsing of untrusted LSASS minidumps with pypykatz.

Everything here runs in a resource-limited child process (see LsassDumpParser._parse_lsass_dump), so this module
must stay importable without the storage/database/DPAPI stack and must return JSON-serializable data.
"""

from datetime import UTC, datetime

from pypykatz.pypykatz import pypykatz


def _ticket_still_valid(end_time: datetime | None) -> bool:
    """True if a Kerberos ticket's EndTime is in the future.

    pypykatz returns EndTime as a naive datetime in UTC (converted from a FILETIME), so compare it with the current UTC
    time, never with naive local time.
    """
    if end_time is None:
        return False
    if end_time.tzinfo is None:
        return end_time > datetime.now(UTC).replace(tzinfo=None)
    return end_time > datetime.now(UTC)


SSPS = [
    "msv_creds",
    "wdigest_creds",
    "ssp_creds",
    "livessp_creds",
    "kerberos_creds",
    "credman_creds",
    "tspkg_creds",
    "dpapi_creds",
]

EMPTY_HASH = "00000000000000000000000000000000"


def _to_hex(value) -> str:
    return value.hex() if hasattr(value, "hex") else str(value)


def _convert_bytes_to_string(value):
    """Convert bytes objects and datetime objects to strings for JSON serialization"""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    elif isinstance(value, datetime):
        return str(value)
    elif hasattr(value, "strftime"):  # Handle other datetime-like objects
        return str(value)
    elif isinstance(value, dict):
        return {k: _convert_bytes_to_string(v) for k, v in value.items()}
    elif isinstance(value, list):
        return [_convert_bytes_to_string(item) for item in value]
    else:
        return value


CREDENTIAL_FIELDS = ("domain", "username", "password", "lmhash", "nthash", "sha1", "masterkey", "ticket")


def _credential(hostname: str, ssp: str, **fields) -> dict:
    return {"hostname": hostname, "ssp": ssp} | {name: fields.get(name) for name in CREDENTIAL_FIELDS}


def parse_lsass_dump(dump_file_path: str, target_hostname: str = "unknown") -> dict:
    """Parse an LSASS minidump with pypykatz and return its contents as JSON-serializable data.

    Returns a dict with:
        logon_sessions: per-session metadata and credentials grouped by SSP
        credentials: flat list of credential dicts (hashes, passwords, DPAPI masterkeys, valid TGTs)
        ticket_count: number of Kerberos tickets found
        masterkeys: "{guid}:sha1" strings of the DPAPI masterkeys found
        dpapi_masterkeys: [{"guid", "masterkey", "sha1_masterkey"}] (hex strings or None) to add to the DPAPI store

    Raises whatever pypykatz raises on a dump it cannot parse.
    """
    pypy_parse = pypykatz.parse_minidump_file(dump_file_path)

    logon_sessions = []
    credentials = []
    tickets = []
    masterkeys = []
    dpapi_masterkeys = []

    for luid in pypy_parse.logon_sessions:
        session = pypy_parse.logon_sessions[luid]

        # Extract session metadata
        session_data = {
            "authentication_id": getattr(session, "authentication_id", luid),
            "session_id": getattr(session, "session_id", None),
            "username": getattr(session, "username", None),
            "domainname": getattr(session, "domainname", None),
            "logon_server": getattr(session, "logon_server", None),
            "logon_time": getattr(session, "logon_time", None),
            "sid": getattr(session, "sid", None),
            "luid": luid,
            "credentials_by_ssp": {},
        }

        # Convert logon_time to string if it exists
        if session_data["logon_time"]:
            session_data["logon_time"] = str(session_data["logon_time"])
        if session_data["sid"]:
            session_data["sid"] = str(session_data["sid"])

        # Process each SSP type for session data AND create flat credentials
        for ssp in SSPS:
            ssp_creds = []
            creds = getattr(session, ssp, [])

            for cred in creds:
                cred_data = {}

                # Common fields
                if hasattr(cred, "username"):
                    cred_data["username"] = cred.username
                if hasattr(cred, "domainname"):
                    cred_data["domainname"] = cred.domainname
                if hasattr(cred, "password"):
                    cred_data["password"] = cred.password
                if hasattr(cred, "credtype"):
                    cred_data["credtype"] = cred.credtype
                if hasattr(cred, "luid"):
                    cred_data["luid"] = cred.luid

                # Extract credential info for the flat credential list (for ALL SSP types)
                domain = getattr(cred, "domainname", None)
                username = getattr(cred, "username", None)
                password = getattr(cred, "password", None)
                lm_hash = getattr(cred, "LMHash", None)
                nt_hash = getattr(cred, "NThash", None)
                sha1 = getattr(cred, "SHAHash", None)

                if lm_hash is not None:
                    lm_hash = _to_hex(lm_hash)
                if nt_hash is not None:
                    nt_hash = _to_hex(nt_hash)
                if sha1 is not None:
                    sha1 = _to_hex(sha1)

                # Create credential for all SSP types that have valid credentials
                if username and (
                    password or (nt_hash and nt_hash != EMPTY_HASH) or (lm_hash and lm_hash != EMPTY_HASH)
                ):
                    credentials.append(
                        _credential(
                            target_hostname,
                            ssp,
                            domain=domain,
                            username=username,
                            password=password,
                            lmhash=lm_hash,
                            nthash=nt_hash,
                            sha1=sha1,
                        )
                    )

                # MSV specific fields for session data
                if ssp == "msv_creds":
                    if hasattr(cred, "LMHash") and cred.LMHash:
                        cred_data["LMHash"] = _to_hex(cred.LMHash)
                    if hasattr(cred, "NThash") and cred.NThash:
                        cred_data["NThash"] = _to_hex(cred.NThash)
                    if hasattr(cred, "SHAHash") and cred.SHAHash:
                        cred_data["SHAHash"] = _to_hex(cred.SHAHash)
                    if hasattr(cred, "DPAPI") and cred.DPAPI:
                        cred_data["DPAPI"] = _to_hex(cred.DPAPI)

                # Kerberos specific fields
                elif ssp == "kerberos_creds":
                    ticket_list = []
                    if hasattr(cred, "tickets"):
                        for ticket in cred.tickets:
                            tickets.append(ticket)
                            # Add ticket info to the session data
                            ticket_info = {
                                "service_name": getattr(ticket, "ServiceName", [None])[0]
                                if hasattr(ticket, "ServiceName") and ticket.ServiceName
                                else None,
                                "client_name": getattr(ticket, "EClientName", [None])[0]
                                if hasattr(ticket, "EClientName") and ticket.EClientName
                                else None,
                                "domain_name": getattr(ticket, "DomainName", None),
                                "end_time": str(getattr(ticket, "EndTime", None))
                                if hasattr(ticket, "EndTime")
                                else None,
                            }
                            ticket_list.append(ticket_info)
                    cred_data["tickets"] = ticket_list
                    if hasattr(cred, "aes128") and cred.aes128:
                        cred_data["aes128"] = _to_hex(cred.aes128)
                    if hasattr(cred, "aes256") and cred.aes256:
                        cred_data["aes256"] = _to_hex(cred.aes256)

                # DPAPI specific fields
                elif ssp == "dpapi_creds":
                    if hasattr(cred, "key_guid"):
                        cred_data["key_guid"] = str(cred.key_guid)
                        # The parent process adds these to the DPAPI store
                        dpapi_masterkeys.append(
                            {
                                "guid": str(cred.key_guid),
                                "masterkey": _to_hex(cred.masterkey) if getattr(cred, "masterkey", None) else None,
                                "sha1_masterkey": _to_hex(cred.sha1_masterkey)
                                if getattr(cred, "sha1_masterkey", None)
                                else None,
                            }
                        )

                    if hasattr(cred, "masterkey") and cred.masterkey:
                        cred_data["masterkey"] = _to_hex(cred.masterkey)
                    if hasattr(cred, "sha1_masterkey") and cred.sha1_masterkey:
                        sha1_hex = _to_hex(cred.sha1_masterkey)
                        cred_data["sha1_masterkey"] = sha1_hex

                        # Add to masterkeys list
                        m = f"{{{cred.key_guid}}}:{sha1_hex}"
                        if m not in masterkeys:
                            masterkeys.append(m)
                            credentials.append(
                                _credential(target_hostname, "dpapi", domain="", username="", masterkey=m)
                            )

                # WDIGEST specific fields
                elif ssp == "wdigest_creds":
                    if hasattr(cred, "password_raw"):
                        if isinstance(cred.password_raw, bytes):
                            cred_data["password_raw"] = cred.password_raw.decode("utf-8", errors="replace")
                        else:
                            cred_data["password_raw"] = str(cred.password_raw) if cred.password_raw is not None else ""

                if cred_data:  # Only add if we have some data
                    ssp_creds.append(_convert_bytes_to_string(cred_data))

            if ssp_creds:  # Only add SSP if it has credentials
                session_data["credentials_by_ssp"][ssp] = ssp_creds

        logon_sessions.append(_convert_bytes_to_string(session_data))

    # Process orphaned credentials
    for cred in pypy_parse.orphaned_creds:
        if cred.credtype == "kerberos":
            for ticket in cred.tickets:
                tickets.append(ticket)

    # Process tickets for TGT detection
    for ticket in tickets:
        if ticket.ServiceName is not None and ticket.ServiceName[0] == "krbtgt":
            if ticket.EClientName is not None and ticket.DomainName is not None:
                if ticket.TargetDomainName is not None and ticket.TargetDomainName != ticket.DomainName:
                    target_domain = ticket.TargetDomainName
                else:
                    target_domain = ticket.DomainName
                # Keep only valid tickets
                if _ticket_still_valid(ticket.EndTime):
                    credentials.append(
                        _credential(
                            target_hostname,
                            "kerberos",
                            domain=ticket.DomainName,
                            username=ticket.EClientName[0],
                            ticket={
                                "file": list(ticket.kirbi_data)[0].split(".kirbi")[0]
                                + "_"
                                + ticket.EndTime.strftime("%Y%m%d%H%M%S")
                                + ".kirbi",
                                "domain": target_domain,
                                "endtime": str(ticket.EndTime),
                            },
                        )
                    )

    return {
        "logon_sessions": logon_sessions,
        "credentials": _convert_bytes_to_string(credentials),
        "ticket_count": len(tickets),
        "masterkeys": masterkeys,
        "dpapi_masterkeys": dpapi_masterkeys,
    }
