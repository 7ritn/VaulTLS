import os
from concurrent.futures import ThreadPoolExecutor

import requests

# Port 2277 of the container, which nginx serves
PUBLIC_URL = os.getenv("VAULTLS_PUBLIC_URL", "http://127.0.0.1:2277")


def status_codes(path, count):
    with requests.Session() as session, ThreadPoolExecutor(max_workers=8) as pool:
        return list(pool.map(lambda _: session.get(PUBLIC_URL + path).status_code, range(count)))


def test_ocsp_rate_limit():
    # The responder is off in this setup, so requests that pass the limit get a 404 from the backend
    codes = status_codes("/ocsp/1/AAAA", 400)
    assert set(codes) == {404, 429}
    # The burst is always let through
    assert codes.count(404) >= 100

    # Other paths on the port are not limited, and CRL files are still served
    assert set(status_codes("/crl/missing.crl", 400)) == {404}
    assert requests.get(PUBLIC_URL + "/api/server/version").status_code == 404
