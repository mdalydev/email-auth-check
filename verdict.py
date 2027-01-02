import tldextract

def aligned(domain, from_domain, mode):

    breakdown_domain = []
    breakdown_from = []
    root_domain = ""
    from_domain_root = ""
    mode = mode.lower()

    if mode == "r": # Relaxed alignment which means domain can be any subdomain of from domain.
        breakdown_domain = tldextract.extract(domain)
        breakdown_from = tldextract.extract(from_domain)
        if breakdown_domain.domain != "" and breakdown_domain.suffix != "" and breakdown_from.domain != "" and breakdown_from.suffix != "":
            root_domain =f"{breakdown_domain.domain}.{breakdown_domain.suffix}"
            from_domain_root = f"{breakdown_from.domain}.{breakdown_from.suffix}"
        else:
            return False
        
        return root_domain.lower() == from_domain_root.lower()

    elif mode == "s":
        return domain.lower() == from_domain.lower()
    else:
        raise ValueError(f"unknown alignment mode: {mode}")

def explain(hdr, dmarc_result, results): #HDR - AUTH RETURN, DMARC_RESULTS - DMARC.PY, RESULTS - AUTH RESULTS
#--------------------------------------------------DKIM------------------------------------------------------------------
    dkim_pf = []
    dkim_response = ""
    dkim_pass = False
    dkim_selector = ""
    domain = ""

    for i in results:
        if i["method"] == "dkim":
            if not aligned(i["domain"], hdr["from-domain"], dmarc_result["tags"]["adkim"]):
                if aligned(i["domain"], hdr["from-domain"], "r"):
                    dkim_pass = False
                    dkim_response = f"selector {i["selector"]} fails on {i["domain"]} due to DMARC strict alignment, either change from header to {hdr["from-domain"]} or use relaxed alignment at _dmarc.{hdr["from-domain"]}."
                    dkim_selector = i["selector"]
                    domain = i["domain"]
                else:
                    dkim_pass = False
                    dkim_response = f"selector {i["selector"]} signed by {i["domain"]}, which fails to align to {hdr["from-domain"]}, enable DKIM signing for this sender."
                    dkim_selector = i["selector"]
                    domain = i["domain"]
                dkim_pf.append({
                    "dkim_pass": dkim_pass,
                    "dkim_response": dkim_response,
                    "dkim_selector": dkim_selector,
                    "domain": domain,
                })
            elif aligned(i["domain"], hdr["from-domain"], dmarc_result["tags"]["adkim"]):
                if i["result"] == "pass":
                    dkim_pass = True
                    dkim_response = f"selector {i["selector"]} passing and aligning"
                    dkim_selector = i["selector"]
                    domain = i["domain"]
                elif i["result"] == "fail":
                    dkim_pass = False
                    dkim_response = f"selector {i["selector"]} aligned to domain but fails, check DNS record at {i["selector"]}.{hdr["from-domain"]}" # Possible addition of is DNS record broken or is signature breaking
                    domain = i["domain"]
                else: 
                    dkim_pass = False
                    dkim_response = f"selector {i["selector"]} returned {i["result"]}"
                    dkim_selector = i["selector"]
                    domain = i["domain"]
                dkim_pf.append({
                    "dkim_pass": dkim_pass,
                    "dkim_response": dkim_response,
                    "dkim_selector": dkim_selector,
                    "domain": domain, 
                })
    haspass = False
    t_keys_pass = []
    t_keys_fail = []
    o_response_dkim = ""
    o_response_dkim_lst = []

    for i in dkim_pf:
        if i["dkim_pass"]:
            haspass = True
            t_keys_pass.append({
                "key": i["dkim_selector"],
                "dkim_response": i["dkim_response"],
                "domain": i["domain"],
            })
        else:
            t_keys_fail.append({
                "key": i["dkim_selector"],
                "dkim_response": i["dkim_response"],
                "domain": i["domain"],
            })
    if not haspass:
        o_response_dkim_lst.append("DKIM fail,")
        if not dkim_pf:
            o_response_dkim_lst.append("No DKIM keys used, enable signing on your email sending provider")
        else:    
            for key in t_keys_fail:
                o_response_dkim_lst.append(f"{key['domain']}: {key['dkim_response']}")
        o_response_dkim = "\n".join(o_response_dkim_lst)
    else:
        o_response_dkim_lst.append("DKIM pass,")
        for key in t_keys_pass:
            o_response_dkim_lst.append(f"{key['domain']}: {key['dkim_response']}")
        if t_keys_fail:
            o_response_dkim_lst.append("Failing keys,")
            for key in t_keys_fail:
                o_response_dkim_lst.append(f"{key['domain']}: {key['dkim_response']}")
        o_response_dkim = "\n".join(o_response_dkim_lst)

#-----------------------------------------------SPF-------------------------------------------------------------------------

    for i in results:
        if i["method"] == "spf":
            if not aligned(i["domain"], hdr["from-domain"], dmarc_result["tags"]["aspf"]):
                if aligned(i["domain"], hdr["from-domain"], "r"):
                    spf_pass = False
                    spf_response = f"SPF is aligned to {i["domain"]}, with strict alignment it fails to pass on {i["domain"]}, change alignment settings or align the return-path with the from domain"
                    spf_selector = i["selector"]
                    domain = i["domain"]
                else:
                    dkim_pass = False
                    dkim_response = f"selector {i["selector"]} signed by {i["domain"]}, which fails to align to {hdr["from-domain"]}, enable DKIM signing for this sender."
                    dkim_selector = i["selector"]
                    domain = i["domain"]
                dkim_pf.append({
                    "dkim_pass": dkim_pass,
                    "dkim_response": dkim_response,
                    "dkim_selector": dkim_selector,
                    "domain": domain,
                })
            elif aligned(i["domain"], hdr["from-domain"], dmarc_result["tags"]["adkim"]):
                if i["result"] == "pass":
                    dkim_pass = True
                    dkim_response = f"selector {i["selector"]} passing and aligning"
                    dkim_selector = i["selector"]
                    domain = i["domain"]
                elif i["result"] == "fail":
                    dkim_pass = False
                    dkim_response = f"selector {i["selector"]} aligned to domain but fails, check DNS record at {i["selector"]}.{hdr["from-domain"]}" # Possible addition of is DNS record broken or is signature breaking
                    domain = i["domain"]
                else: 
                    dkim_pass = False
                    dkim_response = f"selector {i["selector"]} returned {i["result"]}"
                    dkim_selector = i["selector"]
                    domain = i["domain"]
                dkim_pf.append({
                    "dkim_pass": dkim_pass,
                    "dkim_response": dkim_response,
                    "dkim_selector": dkim_selector,
                    "domain": domain, 
                })

    haspass = False
    t_spf_pass = []
    t_spf_fail = []
    o_response_spf = ""
    o_response_spf_lst = []

    for i in dkim_pf:
        if i["spf_pass"]:
            haspass = True
            t_spf_pass.append({
                "key": i["dkim_selector"],
                "dkim_response": i["dkim_response"],
                "domain": i["domain"],
            })
        else:
            t_keys_fail.append({
                "key": i["dkim_selector"],
                "dkim_response": i["dkim_response"],
                "domain": i["domain"],
            })
    if not haspass:
        o_response_dkim_lst.append("DKIM fail,")
        if not dkim_pf:
            o_response_dkim_lst.append("No DKIM keys used, enable signing on your email sending provider")
        else:    
            for key in t_keys_fail:
                o_response_dkim_lst.append(f"{key['domain']}: {key['dkim_response']}")
        o_response_dkim = "\n".join(o_response_dkim_lst)
    else:
        o_response_dkim_lst.append("DKIM pass,")
        for key in t_keys_pass:
            o_response_dkim_lst.append(f"{key['domain']}: {key['dkim_response']}")
        if t_keys_fail:
            o_response_dkim_lst.append("Failing keys,")
            for key in t_keys_fail:
                o_response_dkim_lst.append(f"{key['domain']}: {key['dkim_response']}")
        o_response_dkim = "\n".join(o_response_dkim_lst)







#----------------------------------------------DMARC------------------------------------------------------------------------
    status = dmarc_result["status"]
    result = None
    if status != "ANSWER":
        return f"{hdr['from-domain']} does not have a usable DMARC policy, returns with error {status}"
    else:
        for i in results:
            if i["method"] == "dmarc":
               result = i["result"]