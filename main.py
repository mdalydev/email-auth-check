import email, email.utils
import dns.resolver
import reader, auth_return

rp_non_existent = False
rp_empty = False
eml = "unifi-test.eml"

m = reader.eml_read(eml)

d = auth_return.get_auth(m)

# NEED MORE ERROR HANDLING
# DNS Piece:
from_domain = d["from-domain"]
r_dmarc_policy = dns.resolver.resolve('_dmarc.' + from_domain, 'TXT')

dmarc = ("".join(i.decode() for i in r_dmarc_policy[0].strings)).rstrip(";")

dmarc_tags = dict(i.strip().split("=", 1) for i in (dmarc.split(";")))

print(dmarc_tags)

# need to build a response out if it responds with NX domain as well.

#if "v=DMARC1" not in s_dmarc_policy:
#    print("No DMARC record" + "\n")
#else:
#    print (s_dmarc_policy + "\n")
  
