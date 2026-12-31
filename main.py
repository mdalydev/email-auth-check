import email, email.parser, email.policy, email.utils

with open("unifi-test.eml", "rb") as f:
    m = email.message_from_binary_file(f, policy=email.policy.default)

rp = m.get("Return-Path")

print(m["From"].addresses[0].addr_spec)

if rp is None:
    rp_non_existent = True
    print("Return-Path does not exist")
elif rp.strip() == "<>":
    rp_empty = True
    print("Return-Path is empty")
else:
    print(email.utils.parseaddr(rp)[1])







# for r in m.get_all("Received"):
#    print(r)
