"""Management-plane observation ingestion and bounded evidence API."""
import argparse
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import logging
from urllib.parse import parse_qs, urlsplit

from .config import DEFAULT, NETWORK, load_config
from .metrics import aggregate_metrics, render
from .observations import OBSERVATIONS
from .store import Store


def unique_fields(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError('duplicate JSON field')
        result[key] = value
    return result


def make_server(address, store):
    metrics = aggregate_metrics(store)
    max_body = 512 + 256 * store.config['max_victims_per_report']

    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(2)

        def log_message(self, *_):
            pass

        def reply(self, status, value, content='application/json'):
            raw = value if isinstance(value, bytes) else json.dumps(value, allow_nan=False).encode()
            self.send_response(status)
            self.send_header('Content-Type', content)
            self.send_header('Content-Length', str(len(raw)))
            self.end_headers()
            try:
                self.wfile.write(raw)
            except OSError:
                pass

        def do_GET(self):
            path = urlsplit(self.path)
            status = store.status()
            if path.path == '/health':
                self.reply(200, {'status': 'ok'})
            elif path.path == '/metrics':
                self.reply(200, *render(metrics))
            elif path.path == '/api/v1/status':
                self.reply(200, status)
            elif path.path == '/api/v1/alerts':
                self.reply(200, list(store.alerts))
            elif path.path == '/api/v1/windows':
                starts = parse_qs(path.query).get('start')
                if starts is None:
                    self.reply(200, [{k: w[k] for k in ('window_start', 'window_end', 'complete',
                                                       'missing_detectors', 'truncated_detectors', 'verdict')}
                                     for w in store.history])
                    return
                window = next((w for w in store.history if str(w['window_start']) == starts[0]), None)
                self.reply(200 if window else 404, window or {'error': 'finalized window unavailable'})
            else:
                self.reply(404, {'error': 'unknown endpoint'})

        def do_POST(self):
            if self.path != OBSERVATIONS:
                self.reply(404, {'error': 'unknown endpoint'})
                return
            try:
                lengths = self.headers.get_all('Content-Length', [])
                if (len(lengths) != 1 or self.headers.get('Transfer-Encoding')
                        or self.headers.get_content_type() != 'application/json'):
                    raise ValueError('JSON body with one Content-Length required')
                length = int(lengths[0])
                if not 0 < length <= max_body:
                    raise ValueError('invalid content length')
                body = self.rfile.read(length)
                if len(body) != length:
                    raise ValueError('incomplete body')
                report = json.loads(body, object_pairs_hook=unique_fields)
            except (ValueError, OSError, RecursionError) as exc:
                store.counts['received'] += 1
                store.counts['invalid'] += 1
                self.reply(400, {'error': str(exc)})
                return
            try:
                result = store.submit(report, self.client_address[0])
            except ValueError as exc:
                self.reply(400, {'error': str(exc)})
                return
            if result != 'accepted':
                logging.info(json.dumps(dict(event='observation_' + result,
                                             detector_id=report['detector_id'],
                                             window_start=report['window_start'])))
            self.reply(409 if result == 'late' else 200, {'status': result})

    class Server(HTTPServer):
        def service_actions(self):
            store.advance()

    return Server(address, Handler)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', default=DEFAULT)
    parser.add_argument('--network-config', default=NETWORK)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format='%(message)s')
    config = load_config(args.config, args.network_config)
    with make_server((config['bind'], config['aggregator_port']), Store(config)) as server:
        try:
            server.serve_forever(poll_interval=.2)
        except KeyboardInterrupt:
            pass


if __name__ == '__main__':
    main()
