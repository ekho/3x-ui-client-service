"""Validate the public contract and render offline release assets."""
import html
import json
from pathlib import Path
import subprocess
import sys

import yaml
from jsonschema import Draft202012Validator
from openapi_spec_validator import validate

SOURCE = Path('api/openapi/admin-v1.yaml')
PREFIX = '/admin/v1/'
VALUES = dict(revision=0, expectedRevision=1, rules={'forceDirect':['example.org']},
              fromRevision=0, list='forceProxy', mode='merge', format='json',
              operation='add', entries=[{'list':'forceProxy', 'value':'example.org'}],
              content='list,value,comment\nforceProxy,example.org,demo\n', description='demo',
              previous='example.org', search='example.org', target='example.org', targets=['example.org'],
              account='ABCD-1234-EFGH', email='example@example.invalid', clientId=1,
              device='a'*64, name='Телефон', node='node_demo', initiator='admin',
              limit=50, cursor='1', operationId='op_demo', acknowledge=True, decommissioned=True)


def check(doc):
    validate(doc)
    if doc['openapi'] != '3.1.1' or doc['security'] != [{'bearer': []}]:
        raise ValueError('Expected OAS 3.1.1 and mandatory Bearer token')
    cases = []
    fields = {}
    for path, methods in doc['paths'].items():
        if not path.startswith(PREFIX):
            raise ValueError(path)
        route = path[len(PREFIX):]
        ((method, op),) = methods.items()
        if 'security' in op:
            raise ValueError('Security override on ' + path)
        key = bool(op.get('parameters'))
        if key and op['parameters'] != [{'$ref': '#/components/parameters/IdempotencyKey'}]:
            raise ValueError('Unexpected parameters on ' + path)
        sample = dict(Route=route, Method=method.upper(), Key=key, Valid=True)
        if method == 'get':
            fields[route] = set()
            cases.append(sample)
            continue
        ref = op['requestBody']['content']['application/json']['schema']['$ref']
        schema = doc['components']['schemas'][ref.split('/')[-1]]
        fields[route] = set(schema['properties'])
        required = set(schema.get('required', []))
        if not op['requestBody']['required'] or schema['additionalProperties']:
            raise ValueError('Expected strict JSON body on ' + path)
        for option in schema.get('oneOf', [{}]):
            must = required.union(option.get('required', []))
            body = {k: VALUES[k] for k in must}
            if route == 'routing/import' and 'content' in body:
                body['format'] = 'csv'
            if route == 'routing/preview':
                body['operation'] = option['properties']['operation']['const']
                if body['operation'] == 'import':
                    body['entries'] = VALUES['entries']
            Draft202012Validator({'components': doc['components'], **schema}).validate(body)
            cases.append(dict(sample, Body=body))
            if key:
                cases.append(dict(sample, Body=body, Key=False, Valid=False))
            for k in must:
                cases.append(dict(sample, Body={p:v for p,v in body.items() if p != k}, Valid=False))
        # A body with every property violates mutually exclusive branches.
        cases.append(dict(sample, Body={k: VALUES[k] for k in fields[route]}, Valid='oneOf' not in schema))
    registry = json.loads(subprocess.check_output(
        ['go', 'run', './api/openapi'], input=json.dumps(cases).encode()))
    for route, runtime in registry['fields'].items():
        if fields[route] != set(runtime):
            raise ValueError('Input field mismatch on ' + route)

    for name, response in registry['responses'].items():
        Draft202012Validator({'components': doc['components'],
                              '$ref': '#/components/schemas/'+name}).validate(response)


def render(doc):
    esc = html.escape
    def pretty(obj):
        return '<pre>' + esc(json.dumps(obj, indent=2, ensure_ascii=False)) + '</pre>'
    def expand(node):
        if isinstance(node, list):
            return [expand(v) for v in node]
        if isinstance(node, dict):
            if '$ref' in node:
                target = doc
                for item in node['$ref'].split('/')[1:]:
                    target = target[item]
                return expand(target)
            return {k:expand(v) for k,v in node.items()}
        return node

    title = esc(doc['info']['title'])
    yield f"""<!doctype html><html lang="ru"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title><style>
body{{font:16px/1.55 system-ui;margin:auto;max-width:64rem;padding:1rem;color:#172734}}
h2{{border-top:1px solid #bacbd8;padding-top:1em;overflow-wrap:anywhere}}
pre{{overflow:auto;background:#f1f5f8;padding:1em}}a{{color:#165988}}summary{{cursor:pointer}}
</style><h1>{title}</h1><p>{esc(doc['info']['description'])}</p>
<p><code>Authorization: Bearer &lt;token&gt;</code> · <code>Content-Type: application/json</code></p>"""
    ops = [(path, method, op) for path, methods in doc['paths'].items() for method,op in methods.items()]
    for path, method, op in ops:
        yield f'<div><a href="#{esc(op["operationId"])}">{esc(path)}</a> — {esc(op["summary"])}</div>'
    for path, method, op in ops:
        yield f'<h2 id="{esc(op["operationId"])}">{esc(method.upper())} {esc(path)}</h2><p>{esc(op["summary"])}</p>'
        for param in expand(op.get('parameters', [])):
            yield f'<p><code>{esc(param["name"])}</code> · {esc(param["description"])}</p>'
        if 'requestBody' in op:
            request = expand(op['requestBody']['content']['application/json']['schema'])
            example = {k:VALUES[k] for k in request['properties'] if k not in ('cursor','email')}
            if 'oneOf' in request:
                keys = set(request.get('required', [])) | set(request['oneOf'][0]['required'])
                example = {k:v for k,v in VALUES.items() if k in keys}
                if op['operationId'] == 'routing_preview':
                    example['operation'] = 'apply'
            if 'description' in op:
                yield '<p>' + esc(op['description']) + '</p>'
            yield '<h3>Пример запроса</h3>' + pretty(example)
            yield '<details><summary>Схема запроса</summary>' + pretty(request) + '</details>'
        for status, response in expand(op['responses']).items():
            text = 'Ошибка' if status == 'default' else 'HTTP ' + status
            yield '<details><summary>' + esc(text+' · '+response['description']) + '</summary>'
            yield pretty(response['content']['application/json']['schema']) + '</details>'
    yield '</html>'


if __name__ == '__main__':
    document = yaml.safe_load(SOURCE.read_text())
    check(document)
    out = Path(sys.argv[1])
    out.mkdir(exist_ok=True, parents=True)
    (out / 'admin-v1.json').write_text(json.dumps(document, indent=2, ensure_ascii=False)+'\n')
    (out / 'admin-v1.html').write_text('\n'.join(render(document))+'\n')
