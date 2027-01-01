import reader, auth_return, dmarc, auth_results, verdict

eml = "unifi-test.eml"

m = reader.eml_read(eml)

d = auth_return.get_auth(m)

x = dmarc.get_dmarc(d["from-domain"])
print(x["tags"]["adkim"])
print(x["tags"]["aspf"])
print(d["from-domain"])
y = auth_results.parse_auth_reports(d) # d being the auth_results dict

#z = verdict.aligned(m["from-domain"], y[0]["domain"], x["tags"] )