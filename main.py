import reader, auth_return, dmarc, split

eml = "unifi-test.eml"

m = reader.eml_read(eml)

d = auth_return.get_auth(m)

x = dmarc.get_dmarc(d["from-domain"])

y = split.split_auth(d, x) # d being the auth_results dict, x being full dmarc record.