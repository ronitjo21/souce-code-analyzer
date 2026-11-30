import copy
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from types import SimpleNamespace
import pytest
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.scanner_compat import recover_jsx_text, _restore_position

BACKEND = Path(__file__).resolve().parents[1]
HELPER = BACKEND / 'scripts' / 'semgrep_jsx_retry.cjs'


def test_normalization_changes_only_jsx_text(tmp_path):
    source = 'export const C = () => <div>é Orders & tasks &amp; details {value & mask}{"a & b"}</div>;\n'
    path = tmp_path / 'view.tsx'; path.write_text(source)
    result = subprocess.run(['node', str(HELPER), str(path)], capture_output=True, text=True, check=True)
    normalized = json.loads(result.stdout)
    assert normalized['source'] == source.replace('Orders & tasks', 'Orders &amp; tasks')
    assert len(normalized['edits']) == 1
    assert path.read_text() == source
    original = source.encode()
    offset = original.index(b'value')
    position = _restore_position({'offset': offset + 4, 'line':1, 'col':offset + 5}, normalized['edits'], original)
    assert position == {'offset':offset, 'line':1, 'col':offset+1}


def test_real_scan_detects_code_after_label_at_original_location(tmp_path):
    scanner = BACKEND / '.scanner-venv' / 'bin' / 'python'
    if not scanner.exists():
        pytest.skip('Separate Semgrep runtime is not installed')
    source = 'export const C = () => <div>é Orders & tasks {eval(input)}</div>;\n'
    path = tmp_path / 'view.tsx'; path.write_text(source)
    rule = tmp_path / 'rule.yml'
    rule.write_text('rules:\n- id: detect-eval\n  languages: [typescript]\n  severity: ERROR\n  message: eval requires review\n  pattern: eval($X)\n')
    output = tmp_path / 'scan.json'
    command = [str(scanner), '-m', 'semgrep.console_scripts.pysemgrep', 'scan', '--config', str(rule), '--metrics', 'off', '--json', '--output', str(output), str(path)]
    env = dict(os.environ);env['PATH'] = str(scanner.parent) + os.pathsep + env.get('PATH','')
    subprocess.run(command, env=env, capture_output=True, check=True)
    data = json.loads(output.read_text())
    assert data['errors'], 'Fixture must reproduce the scanner parser failure'
    recovered = recover_jsx_text(data, str(tmp_path), command, env)
    assert recovered['errors'] == []
    assert len(recovered['parser_recovery']) == 1
    assert recovered['parser_recovery'][0]['diagnostics']
    assert len(recovered['results']) == 1
    finding = recovered['results'][0]
    assert finding['path'] == str(path)
    start, end = finding['start'], finding['end']
    assert source.encode()[start['offset']:end['offset']] == b'eval(input)'
    assert start['line'] == 1
    assert source.encode()[start['col']-1:].startswith(b'eval(input)')
    assert path.read_text() == source


def test_failed_retry_keeps_original_diagnostics(tmp_path, monkeypatch):
    path=tmp_path/'view.tsx';path.write_text('<div>A & B</div>')
    data={'results':[], 'errors':[{'type':['PartialParsing'], 'path':str(path), 'message':'`& B` was unexpected'}]}
    original=copy.deepcopy(data)
    run=subprocess.run
    def fail_scanner(command, **kwargs):
        if command[0] == shutil.which('node'):
            return run(command, **kwargs)
        return SimpleNamespace(returncode=2)
    monkeypatch.setattr(subprocess,'run',fail_scanner)
    recovered=recover_jsx_text(data, str(tmp_path), ['scanner','--output','unused',str(path)], os.environ)
    assert recovered['errors'] == original['errors']
    assert recovered['results'] == original['results']
    assert recovered['parser_recovery'] == []


def test_nonjsx_error_not_retried(tmp_path, monkeypatch):
    data={'errors':[{'type':['PartialParsing'], 'path':str(tmp_path/'bad.py'), 'message':'unexpected token'}]}
    monkeypatch.setattr(subprocess,'run',lambda *a,**kw:pytest.fail('Unexpected retry'))
    assert recover_jsx_text(data,str(tmp_path),[],{})['errors']==data['errors']
