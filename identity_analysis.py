"""Bounded AWS IAM fixture analysis. Not an AWS authorization simulator."""
import fnmatch, hashlib, json

SUPPORTED_CONDITION_OPERATORS={'StringEquals','StringLike','ArnEquals','ArnLike','Bool','IpAddress','NotIpAddress','NumericLessThan','NumericLessThanEquals','DateLessThan','DateLessThanEquals'}

def analyze_inventory(doc):
    if not isinstance(doc,dict) or doc.get('schemaVersion')!='cloudsentinel.iam/v1':
        raise ValueError('Expected schemaVersion cloudsentinel.iam/v1')
    entities=doc.get('entities',[]); policies=doc.get('policies',[]); resources=doc.get('sensitiveResources',[])
    if not all(isinstance(x,list) for x in (entities,policies,resources)): raise ValueError('entities, policies and sensitiveResources must be arrays')
    ids=set(); normalized=[]; findings=[]; edges=[]
    for entity in entities:
        if not isinstance(entity,dict) or entity.get('type') not in ('user','role','group','account') or not entity.get('arn'):
            raise ValueError('Each identity entity needs supported type and ARN')
        if entity['arn'] in ids: raise ValueError('Duplicate entity ARN')
        ids.add(entity['arn']); normalized.append(entity)
        for member in entity.get('members',[]): edges.append({'source':member,'target':entity['arn'],'type':'member_of','certainty':'declared'})
        for policy_arn in entity.get('policies',[]): edges.append({'source':entity['arn'],'target':policy_arn,'type':'attached_policy','certainty':'declared'})
        if entity['type']=='role' and entity.get('trustedPrincipals'):
            for principal in entity['trustedPrincipals']: edges.append({'source':principal,'target':entity['arn'],'type':'potential_assume_role','certainty':'partial','reason':'Trust conditions and caller permission are not evaluated'})
    policy_by_arn={}
    for p in policies:
        if not isinstance(p,dict) or not p.get('arn'): raise ValueError('Each policy needs an ARN')
        policy_by_arn[p['arn']]=p
        statements=p.get('document',{}).get('Statement',[])
        if isinstance(statements,dict): statements=[statements]
        if not isinstance(statements,list): raise ValueError('Policy Statement must be object or array')
        for i,st in enumerate(statements):
            if not isinstance(st,dict): continue
            if st.get('Effect')!='Allow': continue
            actions=st.get('Action',[]); resources_stmt=st.get('Resource',[])
            if isinstance(actions,str): actions=[actions]
            if isinstance(resources_stmt,str): resources_stmt=[resources_stmt]
            if not isinstance(actions,list) or not isinstance(resources_stmt,list):
                findings.append({'rule':'IAM-UNSUPPORTED','severity':'Informational','title':'Policy statement requires unsupported shape','policy':p['arn'],'detail':'Analysis is incomplete'}); continue
            wild_actions=[a for a in actions if isinstance(a,str) and ('*' in a)]
            wild_resources=[r for r in resources_stmt if isinstance(r,str) and ('*' in r)]
            cond=st.get('Condition',{})
            unsupported=[op for op in cond if op not in SUPPORTED_CONDITION_OPERATORS] if isinstance(cond,dict) else ['malformed']
            if wild_actions or wild_resources:
                findings.append({'rule':'IAM-BROAD-ALLOW','severity':'High' if '*' in wild_actions else 'Medium','title':'Broad allow statement','policy':p['arn'],'detail':f'Statement {i}: wildcard actions={wild_actions}; wildcard resources={wild_resources}; condition unsupported={unsupported}'})
            for resource in resources:
                arn=resource.get('arn') if isinstance(resource,dict) else None
                if arn and any(fnmatch.fnmatch(arn,pat) for pat in resources_stmt if isinstance(pat,str)):
                    edges.append({'source':p['arn'],'target':arn,'type':'potential_grant','certainty':'partial' if unsupported or st.get('NotAction') or st.get('NotResource') else 'policy_statement_only','reason':'Only this statement is considered; explicit Deny, boundaries, session and organization policies are not fully evaluated','actions':actions})
    for entity in normalized:
        for policy_arn in entity.get('policies',[]):
            if policy_arn not in policy_by_arn: findings.append({'rule':'IAM-MISSING-POLICY','severity':'Informational','title':'Attached policy absent from inventory','principal':entity['arn'],'detail':policy_arn})
    nodes=[{'id':e['arn'],'type':e['type'],'label':e.get('name',e['arn'].split('/')[-1]),'risk':any(x.get('policy') in e.get('policies',[]) and x['rule']=='IAM-BROAD-ALLOW' for x in findings)} for e in normalized]
    nodes += [{'id':p['arn'],'type':'policy','label':p.get('name',p['arn'].split('/')[-1]),'risk':any(x.get('policy')==p['arn'] and x['rule']=='IAM-BROAD-ALLOW' for x in findings)} for p in policies]
    nodes += [{'id':r['arn'],'type':'resource','label':r.get('name',r['arn'].split('/')[-1]),'risk':True} for r in resources if isinstance(r,dict) and r.get('arn')]
    # Build synthetic graph-level findings deterministically, with explicitly partial conclusions.
    for e in edges:
        if e['type']=='potential_grant':
            for owner in normalized:
                if e['source'] in owner.get('policies',[]):
                    edges.append({'source':owner['arn'],'target':e['target'],'type':'potential_access','certainty':'partial','reason':e['reason'],'via':e['source'],'actions':e.get('actions',[])})
    return {'schemaVersion':doc['schemaVersion'],'entities':normalized,'policies':policies,'resources':resources,'nodes':nodes,'edges':edges,'findings':findings,'limitations':['This bounded analyzer does not simulate AWS authorization. Explicit deny, permission boundaries, session policies, Organizations SCPs, resource policies, condition evaluation, and all policy language semantics are not fully evaluated. Any access edge is a partial potential relationship, not proof of exploitability.']}

def graph_hash(result): return hashlib.sha256(json.dumps(result,sort_keys=True).encode()).hexdigest()
