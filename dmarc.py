import dns.resolver

def get_dmarc(d):
    response = ""
    dmarc = ""

    try:
        response = dns.resolver.resolve('_dmarc.' + d, 'TXT')
    except dns.resolver.NXDOMAIN:
        return {
            'status': "NXDOMAIN",
            'tags': None,
        }
    except dns.resolver.NoNameservers:#Backup nameserver option later on down the road.
        return {
            'status': "SERVFAIL",
            'tags': None,
        }
    except dns.resolver.NoAnswer:
        return {
            'status': "NO DMARC",
            'tags': None,
        }
    

    dmarc = ("".join(i.decode() for i in response[0].strings)).rstrip(";")
    if "V=DMARC1" in dmarc.upper():
        dmarc_tags = {
            "adkim": "r",
            "aspf": "r",
        }
        for piece in dmarc.split(";"):
            if piece.strip():
                k, v = piece.strip().split("=", 1)
                dmarc_tags[k.lower()] = v
        return {
            'status': "ANSWER",
            'tags': dmarc_tags,
        }
    else:
        return { # Later implement a wildcard check, just so it says either improper DMARC record or widcard and no dmarc.
            'status': "NO DMARC",
            'tags': None,
        }
    
            

