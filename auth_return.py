import email.utils

def get_auth(m):

    rp = m.get("Return-Path")
    spf_result = m.get("Received-SPF")
    auth_result = m.get("Authentication-Results")
   
    rp_domain = ""
    if rp is not None:
        if rp.strip() == "<>":
            rp = ""

        else:
            rp = email.utils.parseaddr(rp)[1]
            if '@' in rp:
                rp_domain = rp.rsplit('@', 1)[1]

    from_address = ""
    from_domain = ""
    if not m["From"]:
        from_address = "" # No header at all
    elif not m["From"].addresses:
        from_address = "" # Header present but no address in it
    elif len(m["From"].addresses) > 1:
            for i in m["From"].addresses:
                from_address += i.addr_spec + ", "
                from_domain += i.domain + ", "
    else: 
        from_address = m["From"].addresses[0].addr_spec
        from_domain = m["From"].addresses[0].domain


    return {
        'return-path': rp,
        'return-path-domain': rp_domain,
        'spf-result': spf_result,
        'auth-result': auth_result,
        'from-address': from_address,
        'from-domain': from_domain,
    }