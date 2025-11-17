1) Open folder in VS Code.
2) Terminal:
   python -m venv .venv
   .\.venv\Scripts\activate
   pip install -r requirements.txt
   python -m playwright install
3) Run:
   python priv_audit_injected.py --urls https://www.youtube.com https://www.facebook.com https://example-adult-site.com
   or to see the browser:
   python priv_audit_injected.py --urls <urls...> --no-headless
4) Results saved to last_results.json