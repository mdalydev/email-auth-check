def parse_auth_reports(auth):

    clauses = []
    pf = []

    for i in auth["auth-result"].split(";"):
       clauses.append(i.strip())

    for i in clauses:
        if i.strip().startswith("dkim="): # DKIM CLAUSES
            result, domain, method, selector = "", "", "", "N/A"
            for x in i.strip().split():
                if x.startswith("dkim="):
                    method += "dkim"
                    result += x.split("=")[1]
                if x.startswith("header.i="):
                    domain += x.split("@")[1]
                elif x.startswith("header.d="):
                    domain += x.split("=")[1]
                elif x.startswith("header.s="):
                    selector = x.split("=")[1]
            pf.append({
                'method': method,
                'domain': domain,
                'result': result,
                'selector': selector,
            })
        elif i.strip().startswith("spf="): # SPF CLAUSES
            result, domain, method, scope = "", None, "", "NOT FOUND"
            for x in i.strip().split(): #build where it is <>, smtp.helo= and when it has the domain
                if x.startswith("spf="):
                    method = x.split("=")[0]
                    result = x.split("=")[1]
                elif x.startswith("smtp.mailfrom="):
                    if "@" in x:
                        domain = x.split("@")[1]
                        scope = "MAILFROM"
                elif x.startswith("smtp.helo="):
                    if "@" in x:
                            domain = x.split("@")[1]
                            scope = "HELO"
            pf.append({
                'method': method,
                'domain': domain,
                'result': result,
                'scope': scope,
            })
        elif i.strip().lower().startswith("dmarc="): # DMARC CLAUSE
            result, domain, method = "", "", ""
            for x in i.strip().lower().split():
                if x.startswith("dmarc="):
                    method = x.split("=")[0]
                    result = x.split("=")[1]
                if x.startswith("header.from="):
                    domain = x.split("=")[1]
            pf.append({
                'method': method,
                'domain': domain,
                'result': result,
            })
    return pf