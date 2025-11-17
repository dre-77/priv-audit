1) Use: cd C:\Onde\está\salvo\na\pasta\priv_audit
2) Terminal:
   python -m venv .venv
   .\.venv\Scripts\activate
   pip install -r requirements.txt
   python -m playwright install
3) Rode:
   python auditoria_privacidade_injetada.py --url https://exemplo.com

ou

   python auditoria_privacidade_injetada.py --urls https://exemplo.com https://exemplo2.com https://exemplo3.com ....
   *Se der 0%, o site usa bloqueadores de injeção JS, geralmente se resolve usando:*
   python auditoria_privacidade_injetada.py --urls <urls...> --no-headless      *...mas não é garantido*


3.5 (opcional - recomendado): python tornar_legivel.py


4) Se 3.5 for feito: Resultados serão salvos em ultimos_resultados_legivel.txt. À partir daí é só clicar nele e visualizar os resultados.


Resumo simples (passo-a-passo recomendado):

*1º uso (PowerShell):*
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
python -m playwright install

*Usando o código:*
python auditoria_privacidade_injetada.py --url https://exemplo.com   *com '&'s dentro de aspas duplas ("&")*
python tornar_legivel.py


⚠️ Aviso de Segurança: Esta ferramenta executa o código JavaScript em um navegador real (Chromium). Se quiser auditar sites suspeitos de conter malware, recomendo executar esse script dentro de um ambiente isolado (Máquina Virtual ou Container) para evitar riscos ao seu sistema.
O código é ótimo para estudar o comportamento de pop-ups intrusivos! Se quiser estudá-los: clique em um na navegação anônima e, segurando o 'ctrl', quando o link carregar, pressione, em sequência --> L (para selecionar query), C (para copiar), W (para fechar). Depois é só utiliza-lo! Mas lembre-se: Use com reponsabilidade.
