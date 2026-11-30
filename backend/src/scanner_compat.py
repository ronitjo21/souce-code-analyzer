"""Retry known JSX-text grammar failures using equivalent HTML entities.

Only temporary inputs change. Original diagnostics are retained as recovery
provenance; unsuccessful retries never remove scanner errors.
"""
import copy
import json
import shutil
import subprocess
import tempfile
from pathlib import Path


def _restore_position(position, edits, original):
    offset = position.get('offset')
    if not isinstance(offset, int):
        return position
    restored = offset
    for index, edit in enumerate(edits):
        insertion = edit + 1 + index * 4
        restored -= min(4, max(0, offset - insertion))
    restored = max(0, min(len(original), restored))
    start = original.rfind(b'\n', 0, restored) + 1
    return {**position, 'offset': restored, 'line': original.count(b'\n', 0, restored) + 1, 'col': restored - start + 1}


def recover_jsx_text(data, repo_path, command, environment):
    root = Path(repo_path).resolve()
    recovered = []
    node = shutil.which('node')
    if not node:
        return data
    helper = Path(__file__).resolve().parents[1] / 'scripts' / 'semgrep_jsx_retry.cjs'
    candidates = {}
    for error in data.get('errors', []):
        if 'PartialParsing' not in str(error.get('type', '')) or '`&' not in error.get('message', ''):
            continue
        path = Path(error.get('path', ''))
        if not path.is_absolute():
            path = root / path
        path = path.resolve()
        if root in path.parents and path.suffix in ('.tsx', '.jsx'):
            candidates.setdefault(path, []).append(error)
    for path, diagnostics in candidates.items():
        try:
            normalized = subprocess.run([node, str(helper), str(path)], capture_output=True, text=True, timeout=15)
            if normalized.returncode:
                continue  # Babel must accept the original file before normalization.
            payload = json.loads(normalized.stdout)
            edits = payload['edits']
            if not edits:
                continue
            original = path.read_bytes()
            with tempfile.TemporaryDirectory(prefix='source-semgrep-jsx-') as temporary:
                target = Path(temporary) / path.relative_to(root)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(payload['source'], encoding='utf-8')
                output = Path(temporary) / 'result.json'
                retry = list(command)
                retry[retry.index('--output') + 1] = str(output)
                retry[-1] = str(target)
                result = subprocess.run(retry, capture_output=True, env=environment, timeout=120)
                if result.returncode not in (0, 1) or not output.exists():
                    continue
                report = json.loads(output.read_text())
                if report.get('errors') or str(target) not in report.get('paths', {}).get('scanned', []):
                    continue
                findings = report.get('results', [])
                # Never accept a finding that cannot be mapped to original bytes.
                if any(not isinstance(f.get(edge, {}).get('offset'), int) for f in findings for edge in ('start','end')):
                    continue
                def restore_nested(value):
                    if isinstance(value, dict):
                        for key, item in list(value.items()):
                            if isinstance(item, dict) and {'offset', 'line', 'col'} <= item.keys():
                                value[key] = _restore_position(item, edits, original)
                            else:
                                restore_nested(item)
                    elif isinstance(value, list):
                        for item in value:
                            restore_nested(item)
                for finding in findings:
                    finding['path'] = str(path)
                    restore_nested(finding)
                    finding.setdefault('extra', {})['parser_compatibility'] = 'JSX text ampersands encoded as equivalent &amp; in a temporary copy; positions mapped to original source.'
                def same_file(finding):
                    candidate = Path(finding.get('path', ''))
                    return (candidate if candidate.is_absolute() else root / candidate).resolve() == path
                data['results'] = [f for f in data.get('results', []) if not same_file(f)] + findings
                data['errors'] = [e for e in data.get('errors', []) if e not in diagnostics]
                recovered.append({'path': str(path.relative_to(root)), 'method': 'jsx_text_entity_encoding', 'diagnostics': copy.deepcopy(diagnostics), 'replacements': len(edits)})
        except (OSError, ValueError, subprocess.SubprocessError, KeyError):
            continue
    data['parser_recovery'] = recovered
    return data
