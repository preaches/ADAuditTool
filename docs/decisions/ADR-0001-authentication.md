# ADR-0001 — authentication

Status • Draft for implementation qualification

Use the logged-on Windows identity through SSPI Negotiate. Prefer validated LDAPS. For LDAP on port 389 require negotiated signing and sealing and abort if the requested protection fails. Keep any later interactive credential prompt inside the transport boundary. Gate 3 must test domain policy, certificate failure and lack of readable evidence under an ordinary user token. [Microsoft session options](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/ldap/session-options)
