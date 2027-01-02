import reader, auth_return, dmarc, auth_results, verdict

eml = "unifi-test.eml"

m = reader.eml_read(eml)

d = auth_return.get_auth(m)

x = dmarc.get_dmarc(d["from-domain"])
print(x["tags"]["adkim"])
print(x["tags"]["aspf"])
print(d["from-domain"])
print(d["return-path-domain"]+ "\n")
y = auth_results.parse_auth_reports(d) # d being the auth_results dict

for i in y :
    if i["method"] == "spf":
        spf_alignment = verdict.aligned(i["domain"], d["from-domain"], x["tags"]["aspf"])

print("spf aligned: " + str(spf_alignment))

for i in y:
    if i["method"] == "dkim":
        dkim_alignment = verdict.aligned(i["domain"], d["from-domain"], x["tags"]["adkim"])
        print ("dkim aligned: " + str(dkim_alignment))

print (verdict.explain(d, x, y)) #D IS AUTH HEADERS, X DMARC RESULTS, Y IS ALL P/F FOR DMARC SPF DKIM