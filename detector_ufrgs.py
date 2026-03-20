import os
from dotenv import load_dotenv
import streamlit as st
import pandas as pd
import datetime
import random
import time
import requests
import re
import hashlib
from datetime import timedelta

# Carrega as variáveis do .env
load_dotenv()

# ============================================
# INICIALIZAÇÃO DO HISTÓRICO (SISTEMA DE LOGS)
# ============================================

# Inicializar histórico de eventos
if 'historico_eventos' not in st.session_state:
    st.session_state.historico_eventos = []

def adicionar_ao_historico(tipo, descricao, detalhes, criticidade="Baixa"):
    """Função para adicionar eventos ao histórico em tempo real"""
    novo_evento = {
        'Timestamp': datetime.datetime.now().strftime('%H:%M:%S'),
        'Data': datetime.datetime.now().strftime('%d/%m/%Y'),
        'Tipo': tipo,
        'Descricao': descricao,
        'Detalhes': detalhes,
        'Criticidade': criticidade
    }
    st.session_state.historico_eventos.insert(0, novo_evento)  # Insere no início
    # Manter apenas os últimos 100 eventos
    if len(st.session_state.historico_eventos) > 100:
        st.session_state.historico_eventos = st.session_state.historico_eventos[:100]

# ============================================
# CONFIGURAÇÃO DA PÁGINA
# ============================================
st.set_page_config(
    page_title="Detector de Ameaças - UFRGS", 
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ============================================
# CONFIGURAÇÃO DA API VIRUSTOTAL
# ============================================
# Pega a chave do ambiente (já protegida no .env)
VT_API_KEY = os.getenv('VT_API_KEY', '')

# Cache para não exceder limite da API grátis (4 consultas/minuto)
@st.cache_data(ttl=300)
def consultar_virustotal(arquivo_hash=None, url=None, ip=None):
    """
    Consulta a API do VirusTotal para verificar reputação
    """
    headers = {
        "x-apikey": VT_API_KEY,
        "Accept": "application/json"
    }
    
    resultados = {}
    
    try:
        # Consultar por IP
        if ip and VT_API_KEY:
            response = requests.get(
                f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                headers=headers,
                timeout=10
            )
            if response.status_code == 200:
                data = response.json()['data']['attributes']
                resultados['ip'] = {
                    'ip': ip,
                    'malicioso': data['last_analysis_stats']['malicious'],
                    'suspeito': data['last_analysis_stats']['suspicious'],
                    'pais': data.get('country', 'Desconhecido'),
                    'as_owner': data.get('as_owner', 'Desconhecido')
                }
        
        # Consultar por URL
        elif url and VT_API_KEY:
            url_id = hashlib.sha256(url.encode()).hexdigest()
            response = requests.get(
                f"https://www.virustotal.com/api/v3/urls/{url_id}",
                headers=headers,
                timeout=10
            )
            if response.status_code == 200:
                data = response.json()['data']['attributes']
                resultados['url'] = {
                    'url': url,
                    'malicioso': data['last_analysis_stats']['malicious'],
                    'suspeito': data['last_analysis_stats']['suspicious'],
                    'categorias': data.get('categories', {})
                }
        
        else:
            resultados['demo'] = {
                'status': 'modo_demonstracao',
                'mensagem': 'Configure sua chave da API para consultas reais'
            }
            
    except Exception as e:
        resultados['erro'] = str(e)
    
    return resultados

# ============================================
# FUNÇÕES DE TESTE DE SITES E ARQUIVOS
# ============================================

def testar_disponibilidade_site(url):
    """Testa se um site está online e mede tempo de resposta"""
    try:
        inicio = time.time()
        resposta = requests.get(url, timeout=5, headers={
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })
        tempo = time.time() - inicio
        
        if resposta.status_code == 200:
            return {
                'status': '🟢 Online',
                'codigo': resposta.status_code,
                'tempo': f'{tempo:.2f}s',
                'tamanho': f'{len(resposta.content)/1024:.1f}KB'
            }
        else:
            return {
                'status': f'⚠️ Erro',
                'codigo': resposta.status_code,
                'tempo': f'{tempo:.2f}s'
            }
    except requests.exceptions.Timeout:
        return {'status': '🔴 Timeout', 'codigo': 408}
    except requests.exceptions.ConnectionError:
        return {'status': '🔴 Offline', 'codigo': 0}
    except Exception as e:
        return {'status': f'🔴 Erro: {str(e)[:30]}', 'codigo': 0}

def verificar_reputacao_site(url):
    """Verifica se um site é suspeito (lista negra local + VirusTotal)"""
    sites_maliciosos_conhecidos = [
        'phishing-sei.ufrgs-login.com',
        'moodle-ufrgs-verify.net',
        'login-ufrgs-seguro.org',
        'webmail-ufrgs-verify.com',
        'ufrgs-br.com',
        'portal-servidor-ufrgs.net'
    ]
    
    for site in sites_maliciosos_conhecidos:
        if site in url.lower():
            return {
                'status': '🔴 MALICIOSO',
                'score': 9,
                'fonte': 'Lista Negra Local',
                'evidencias': [
                    'Domínio registrado recentemente',
                    'Tentativa de phishing conhecida',
                    'Cópia fraudulenta do portal UFRGS'
                ]
            }
    
    if VT_API_KEY:
        vt_result = consultar_virustotal(url=url)
        if 'url' in vt_result and vt_result['url']['malicioso'] > 0:
            return {
                'status': '🔴 MALICIOSO',
                'score': vt_result['url']['malicioso'],
                'fonte': 'VirusTotal',
                'evidencias': [
                    f"{vt_result['url']['malicioso']} engines detectaram como malicioso",
                    f"{vt_result['url']['suspeito']} engines suspeitas"
                ]
            }
    
    return {
        'status': '🟢 NORMAL',
        'score': 0,
        'fonte': 'Verificação Local',
        'evidencias': ['Nenhum indicador de maliciosidade']
    }

def analisar_log_web(conteudo):
    """Analisa logs de servidor web em busca de ataques"""
    ataques_detectados = []
    linhas = conteudo.split('\n')
    
    padroes_ataque = {
        'SQL Injection': ['union', 'select', 'insert', 'drop', '--', ';', '1=1', 'or 1=1'],
        'XSS': ['<script', 'javascript:', 'onerror=', 'onload=', 'alert('],
        'Path Traversal': ['../', '..\\', '/etc/passwd', 'windows\\system32', 'c:\\'],
        'Web Shell': ['.php?cmd=', '.asp?exec=', 'shell.php', 'cmd.exe', 'whoami', 'id;'],
        'LFI/RFI': ['include=', 'require=', 'page=', 'file=', 'document=']
    }
    
    for i, linha in enumerate(linhas[:500]):
        for tipo_ataque, padroes in padroes_ataque.items():
            for padrao in padroes:
                if padrao.lower() in linha.lower():
                    ip_match = re.search(r'\d+\.\d+\.\d+\.\d+', linha)
                    ip = ip_match.group(0) if ip_match else 'N/A'
                    
                    ataques_detectados.append({
                        'linha': i+1,
                        'timestamp': linha[:20] if len(linha) > 20 else linha,
                        'tipo_ataque': tipo_ataque,
                        'padrao': padrao,
                        'ip': ip,
                        'url': extrair_url_log(linha)
                    })
                    break
            if len(ataques_detectados) > 100:
                break
    
    return ataques_detectados

def extrair_url_log(linha):
    """Extrai URL de uma linha de log"""
    padroes = [
        r'"(?:GET|POST|PUT|DELETE)\s+([^"]+)"',
        r'"(?:GET|POST|PUT|DELETE)\s+([^\s]+)',
        r'\]\s+"([^"]+)"\s+\d+'
    ]
    
    for padrao in padroes:
        match = re.search(padrao, linha)
        if match:
            return match.group(1)[:50]
    return 'N/A'

# ============================================
# FUNÇÃO PRINCIPAL DE DETECÇÃO
# ============================================

def detectar_ameaca(eventos):
    """Analisa eventos e detecta ameaças"""
    ameacas_detectadas = []
    
    for evento in eventos:
        score = 0
        evidencias = []
        playbook = None
        criticidade = "Baixa"
        acoes_imediatas = []
        
        if evento['tipo'] == 'login':
            if evento.get('pais') != evento.get('pais_habitual'):
                score += 3
                evidencias.append("📍 Login de localização geográfica atípica")
            
            hora = evento.get('hora', 0)
            if hora < 6 or hora > 22:
                score += 2
                evidencias.append("⏰ Acesso fora do horário comercial")
            
            if evento.get('mfa_falhas', 0) > 5:
                score += 4
                evidencias.append("🔔 Possível MFA Fatigue Attack")
            
            if evento.get('user_agent') in ['unknown', 'bot', 'script', 'python', 'curl']:
                score += 2
                evidencias.append("🤖 User-agent não reconhecido")
            
            if score >= 5:
                playbook = "A - Comprometimento de Contas"
                acoes_imediatas = [
                    "1. Bloquear conta imediatamente",
                    "2. Revogar todos os tokens de sessão",
                    "3. Reset de senha e notificação ao usuário",
                    "4. Preservar logs de autenticação"
                ]
                criticidade = "🔴 CRÍTICA" if score >= 8 else "🟠 ALTA"
        
        elif evento['tipo'] == 'servidor':
            if evento.get('arquivo_suspeito') and any(ext in evento['arquivo_suspeito'].lower() for ext in ['.php', '.asp', '.jsp', '.cgi', '.aspx']):
                score += 5
                evidencias.append(f"🐚 Possível Web Shell: {evento['arquivo_suspeito']}")
            
            if evento.get('processo') in ['xmrig', 'minerd', 'cgminer', 'cpuminer']:
                score += 4
                evidencias.append("⛏️ Processo de mineração detectado")
            
            if evento.get('conexao_externa') and evento.get('porta') in [4444, 8080, 1337, 6667, 31337, 4443]:
                score += 4
                evidencias.append(f"📡 Conexão suspeita para porta {evento['porta']}")
            
            if evento.get('cron_alterado'):
                score += 3
                evidencias.append("⏱️ Tarefa agendada modificada")
            
            if score >= 5:
                playbook = "B - Comprometimento de Servidores"
                acoes_imediatas = [
                    "1. Isolar servidor da rede",
                    "2. Coletar dump de memória RAM",
                    "3. Remover Web Shells/backdoors",
                    "4. Escanear servidores adjacentes"
                ]
                criticidade = "🔴 CRÍTICA (Root Access)" if score >= 8 else "🟠 ALTA"
        
        elif evento['tipo'] == 'rede':
            if evento.get('upload_mbps', 0) > 100:
                score += 4
                evidencias.append(f"📤 Pico de upload: {evento['upload_mbps']} Mbps")
            
            if evento.get('destino') in ['aws', 'gcp', 'azure'] and not evento.get('autorizado'):
                score += 3
                evidencias.append("☁️ Conexão para nuvem não autorizada")
            
            if evento.get('query_sql') and any(palavra in evento['query_sql'].lower() for palavra in ['union', 'select *', 'drop', 'into outfile']):
                score += 5
                evidencias.append(f"💾 Query SQL suspeita")
            
            if evento.get('dns_requests', 0) > 1000:
                score += 4
                evidencias.append("🔄 Possível DNS Tunneling")
            
            if score >= 5:
                playbook = "C - Vazamento de Informações"
                acoes_imediatas = [
                    "1. Bloquear exfiltração",
                    "2. Acionar DPO - LGPD Art. 48",
                    "3. Inventariar dados acessados",
                    "4. Preservar logs para ANPD"
                ]
                criticidade = "🔴 CRÍTICA (LGPD)" if score >= 8 else "🟠 ALTA"
        
        elif evento['tipo'] == 'infra':
            if evento.get('pps', 0) > 50000:
                score += 5
                evidencias.append(f"📊 Pico de PPS: {evento['pps']}")
            
            if evento.get('syn_incompletas', 0) > 1000:
                score += 4
                evidencias.append("🔄 Possível SYN Flood")
            
            if evento.get('conexoes_lentas', 0) > 200:
                score += 4
                evidencias.append("🐢 Slowloris/Low & Slow attack")
            
            if evento.get('amplificacao') and evento['amplificacao'] > 50:
                score += 5
                evidencias.append(f"📣 Amplificação DNS (fator {evento['amplificacao']}x)")
            
            if score >= 5:
                playbook = "D - Ataques DoS/DDoS"
                acoes_imediatas = [
                    "1. Ativar Scrubbing Center",
                    "2. Aplicar Rate Limiting",
                    "3. Configurar regras de WAF",
                    "4. Acionar provedor de internet"
                ]
                criticidade = "🔴 CRÍTICA (Link saturado)" if score >= 8 else "🟠 ALTA"
        
        if playbook:
            ameacas_detectadas.append({
                'timestamp': evento.get('timestamp', datetime.datetime.now()),
                'tipo_ataque': playbook,
                'criticidade': criticidade,
                'evidencias': evidencias,
                'score': score,
                'acoes': acoes_imediatas,
                'origem': evento.get('origem', 'desconhecida')
            })
    
    return ameacas_detectadas

# ============================================
# INTERFACE PRINCIPAL
# ============================================

with st.sidebar:
    st.image("https://img.icons8.com/?size=100&id=92085&format=png&color=000000", width=80)
    st.title("🛡️ Tratamento de Incidentes")
    st.markdown("---")
    
    st.header("📋 Playbooks Disponíveis")
    st.markdown("""
    - **A** - Comprometimento de Contas 
    - **B** - Comprometimento de Servidores 
    - **C** - Vazamento de Informações 
    - **D** - Ataques DoS/DDoS 
    """)
    
    st.markdown("---")
    
    with st.expander("⚙️ Configuração da API"):
        chave_input = st.text_input("VirusTotal API Key", type="password")
        if chave_input:
            st.session_state['vt_key'] = chave_input
            st.success("✅ Chave configurada!")
        else:
            st.info("ℹ️ Sem chave = modo demonstração")
            if 'vt_key' not in st.session_state:
                st.session_state['vt_key'] = VT_API_KEY
    
    st.markdown("---")
    st.caption("🎯 Hackers do Bem - Resposta a Incidentes")

# Abas principais
tab1, tab2, tab4, tab5 = st.tabs([
    "📡 Detector em Tempo Real", 
    "📊 Logs e Estatísticas", 
    "🌐 Testar Sites",
    "📁 Upload de Arquivos"
])

# ============================================
# ABA 1: DETECTOR EM TEMPO REAL
# ============================================
with tab1:
    st.header("🎮 Simulador de Cenários")
    
    col1, col2 = st.columns([1, 1])
    
    with col1:
        st.subheader("Gerar Eventos de Teste")
        
        if st.button("📧 Simular Phishing (Comp. Contas)", use_container_width=True):
            if 'eventos' not in st.session_state:
                st.session_state.eventos = []
            
            novo_evento = {
                'timestamp': datetime.datetime.now(),
                'tipo': 'login',
                'pais': random.choice(['Rússia', 'China', 'Nigéria', 'Ucrânia']),
                'pais_habitual': 'Brasil',
                'hora': random.randint(0, 5),
                'mfa_falhas': random.randint(6, 15),
                'user_agent': random.choice(['unknown', 'python-requests', 'curl']),
                'origem': f"{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}"
            }
            st.session_state.eventos.append(novo_evento)
            
            # Registrar no histórico
            adicionar_ao_historico(
                tipo="🔴 Comp. Contas",
                descricao="Phishing - Login Anômalo",
                detalhes=f"IP: {novo_evento['origem']} | País: {novo_evento['pais']} | Horário: {novo_evento['hora']}h",
                criticidade="Alta"
            )
            
            st.success("✅ Evento de phishing simulado e registrado!")
            time.sleep(0.3)
            st.rerun()
        
        if st.button("🐚 Simular Web Shell (Comp. Servidor)", use_container_width=True):
            if 'eventos' not in st.session_state:
                st.session_state.eventos = []
            
            arquivo = random.choice(['shell.php', 'cmd.aspx', 'backdoor.jsp', 'mini.php', 'r57.php'])
            novo_evento = {
                'timestamp': datetime.datetime.now(),
                'tipo': 'servidor',
                'arquivo_suspeito': arquivo,
                'processo': random.choice(['xmrig', 'minerd', 'cgminer']),
                'conexao_externa': True,
                'porta': random.choice([4444, 8080, 1337, 6667]),
                'cron_alterado': True,
                'origem': 'Servidor Web'
            }
            st.session_state.eventos.append(novo_evento)
            
            adicionar_ao_historico(
                tipo="🖥️ Comp. Servidor",
                descricao="Web Shell Detectada",
                detalhes=f"Arquivo: {arquivo} | Porta C2: {novo_evento['porta']}",
                criticidade="Crítica"
            )
            
            st.success("✅ Evento de web shell simulado e registrado!")
            time.sleep(0.3)
            st.rerun()
        
        if st.button("📤 Simular Exfiltração (Vazamento)", use_container_width=True):
            if 'eventos' not in st.session_state:
                st.session_state.eventos = []
            
            destino = random.choice(['aws', 'gcp', 'azure'])
            novo_evento = {
                'timestamp': datetime.datetime.now(),
                'tipo': 'rede',
                'upload_mbps': random.randint(200, 800),
                'destino': destino,
                'autorizado': False,
                'query_sql': random.choice([
                    "SELECT * FROM usuarios; UNION SELECT * FROM senhas",
                    "SELECT * FROM dados_sensiveis INTO OUTFILE"
                ]),
                'dns_requests': random.randint(1500, 5000),
                'origem': 'Banco de Dados'
            }
            st.session_state.eventos.append(novo_evento)
            
            adicionar_ao_historico(
                tipo="📤 Vazamento",
                descricao="Exfiltração de Dados",
                detalhes=f"{novo_evento['upload_mbps']} Mbps para {destino.upper()}",
                criticidade="Crítica"
            )
            
            st.success("✅ Evento de exfiltração simulado e registrado!")
            time.sleep(0.3)
            st.rerun()
        
        if st.button("🌊 Simular DDoS (Ataque Volumétrico)", use_container_width=True):
            if 'eventos' not in st.session_state:
                st.session_state.eventos = []
            
            pps = random.randint(80000, 300000)
            novo_evento = {
                'timestamp': datetime.datetime.now(),
                'tipo': 'infra',
                'pps': pps,
                'syn_incompletas': random.randint(2000, 10000),
                'conexoes_lentas': random.randint(250, 1000),
                'amplificacao': random.randint(60, 150),
                'origem': 'Link de Internet'
            }
            st.session_state.eventos.append(novo_evento)
            
            adicionar_ao_historico(
                tipo="🌊 DDoS",
                descricao="Ataque Volumétrico",
                detalhes=f"{pps:,} PPS | SYN Flood detectado",
                criticidade="Crítica"
            )
            
            st.success("✅ Evento de DDoS simulado e registrado!")
            time.sleep(0.3)
            st.rerun()
        
        if st.button("🧹 Limpar Eventos", use_container_width=True):
            st.session_state.eventos = []
            st.success("✅ Eventos limpos!")
            time.sleep(0.3)
            st.rerun()
    
    with col2:
        st.subheader("📋 Eventos Recentes")
        eventos = st.session_state.get('eventos', [])
        if eventos:
            df_eventos = pd.DataFrame([
                {
                    'Hora': e['timestamp'].strftime('%H:%M:%S'),
                    'Tipo': e['tipo'],
                    'Indicador': list(e.keys())[3] if len(e.keys()) > 3 else 'N/A'
                }
                for e in eventos[-5:]
            ])
            st.dataframe(df_eventos, use_container_width=True)
        else:
            st.info("Clique nos botões para gerar eventos")
    
    st.markdown("---")
    st.subheader("🚨 Resultados da Detecção")
    
    if st.button("🔍 EXECUTAR DETECÇÃO", type="primary", use_container_width=True):
        eventos = st.session_state.get('eventos', [])
        if eventos:
            with st.spinner("Analisando eventos..."):
                time.sleep(1)
                deteccoes = detectar_ameaca(eventos)
                
                if deteccoes:
                    for idx, det in enumerate(deteccoes):
                        with st.expander(f"{det['criticidade']} {det['tipo_ataque']} - {det['timestamp'].strftime('%H:%M:%S')}", expanded=(idx==0)):
                            col_a, col_b = st.columns([1, 2])
                            with col_a:
                                st.markdown("**🎯 Evidências Detectadas:**")
                                for ev in det['evidencias']:
                                    st.markdown(f"- {ev}")
                                st.markdown(f"**Score:** {det['score']}/10")
                            
                            with col_b:
                                st.markdown("**⚡ Ações Imediatas:**")
                                for acao in det['acoes']:
                                    st.markdown(f"- {acao}")
                else:
                    st.success("✅ Nenhuma ameaça detectada")
        else:
            st.warning("⚠️ Nenhum evento para analisar")

# ============================================
# ABA 2: LOGS E ESTATÍSTICAS (VERSÃO DINÂMICA)
# ============================================
with tab2:
    st.header("📊 Logs e Estatísticas em Tempo Real")
    
    # Sub-abas
    sub_tab1, sub_tab2 = st.tabs(["📋 Eventos Registrados", "📈 Estatísticas"])
    
    with sub_tab1:
        st.subheader("Histórico de Eventos")
        
        if st.session_state.historico_eventos:
            df_eventos = pd.DataFrame(st.session_state.historico_eventos)
            st.dataframe(
                df_eventos[['Timestamp', 'Data', 'Tipo', 'Descricao', 'Detalhes', 'Criticidade']],
                use_container_width=True,
                height=400
            )
            
            if st.button("🧹 Limpar Histórico", use_container_width=True):
                st.session_state.historico_eventos = []
                st.rerun()
        else:
            st.info("ℹ️ Nenhum evento registrado ainda. Realize testes nas abas 'Detector' ou 'Testar Sites'!")
    
    with sub_tab2:
        st.subheader("Estatísticas em Tempo Real")
        
        if st.session_state.historico_eventos:
            df_stats = pd.DataFrame(st.session_state.historico_eventos)
            
            col_s1, col_s2, col_s3, col_s4 = st.columns(4)
            with col_s1:
                st.metric("Total de Eventos", len(df_stats))
            with col_s2:
                criticos = len(df_stats[df_stats['Criticidade'] == 'Crítica'])
                st.metric("Eventos Críticos", criticos)
            with col_s3:
                altos = len(df_stats[df_stats['Criticidade'] == 'Alta'])
                st.metric("Eventos de Alta", altos)
            with col_s4:
                baixos = len(df_stats[df_stats['Criticidade'] == 'Baixa'])
                st.metric("Eventos de Baixa", baixos)
            
            st.subheader("Eventos por Tipo")
            tipo_counts = df_stats['Tipo'].value_counts().reset_index()
            tipo_counts.columns = ['Tipo', 'Quantidade']
            st.bar_chart(tipo_counts.set_index('Tipo'))
            
            st.subheader("Eventos por Dia")
            df_stats['Data'] = pd.to_datetime(df_stats['Data'], format='%d/%m/%Y')
            eventos_por_dia = df_stats.groupby('Data').size().reset_index(name='Quantidade')
            st.line_chart(eventos_por_dia.set_index('Data'))
        else:
            st.info("ℹ️ Nenhum dado para estatísticas. Realize testes primeiro!")

# ============================================
# ABA 4: TESTAR SITES
# ============================================
with tab4:
    st.header("🌐 Testar Sites em Tempo Real")
    
    col_t1, col_t2 = st.columns([2, 1])
    
    with col_t1:
        url = st.text_input("Digite a URL para testar:", "https://www.google.com.br")
    
    with col_t2:
        testar = st.button("🔍 Testar Agora", type="primary", use_container_width=True)
    
    if testar:
        with st.spinner(f"Testando {url}..."):
            disponibilidade = testar_disponibilidade_site(url)
            reputacao = verificar_reputacao_site(url)
            
            # Registrar no histórico
            if reputacao['status'] == '🔴 MALICIOSO':
                adicionar_ao_historico(
                    tipo="⚠️ Site Malicioso",
                    descricao="Site detectado como ameaça",
                    detalhes=f"URL: {url} | Score: {reputacao['score']}",
                    criticidade="Crítica"
                )
            else:
                adicionar_ao_historico(
                    tipo="✅ Site Verificado",
                    descricao="Site seguro",
                    detalhes=f"URL: {url} | Status: {disponibilidade['status']}",
                    criticidade="Baixa"
                )
            
            col_r1, col_r2, col_r3 = st.columns(3)
            
            with col_r1:
                st.subheader("📡 Disponibilidade")
                if disponibilidade['codigo'] == 200:
                    st.success(f"✅ {disponibilidade['status']}")
                else:
                    st.error(f"❌ {disponibilidade['status']}")
                st.metric("Código HTTP", disponibilidade['codigo'])
                if 'tempo' in disponibilidade:
                    st.metric("Tempo", disponibilidade['tempo'])
            
            with col_r2:
                st.subheader("🔒 Reputação")
                if reputacao['status'] == '🔴 MALICIOSO':
                    st.error(reputacao['status'])
                else:
                    st.success(reputacao['status'])
                st.metric("Score", reputacao['score'])
                st.caption(f"Fonte: {reputacao['fonte']}")
            
            with col_r3:
                st.subheader("⚠️ Evidências")
                for ev in reputacao['evidencias']:
                    st.warning(ev)
            
            if VT_API_KEY:
                with st.expander("🔬 Detalhes VirusTotal"):
                    vt_result = consultar_virustotal(url=url)
                    st.json(vt_result)
    
    with st.expander("📋 Sites sugeridos para teste"):
        st.markdown("""
        **Legítimos:**
        - https://www.ufrgs.br
        - https://moodle.ufrgs.br
        - https://sei.ufrgs.br
        
        **Suspeitos (demonstração):**
        - http://phishing-sei.ufrgs-login.com
        - http://moodle-ufrgs-verify.net
        """)

# ============================================
# ABA 5: UPLOAD DE ARQUIVOS
# ============================================
with tab5:
    st.header("📁 Upload e Análise de Arquivos")
    
    tipo_arquivo = st.radio(
        "Tipo de arquivo para análise:",
        ["Log de Servidor Web (Apache/Nginx)", 
         "Log do Windows (Security.evtx)",
         "Arquivo de configuração",
         "Qualquer arquivo (buscar IoCs)"]
    )
    
    arquivo = st.file_uploader(
        "Selecione o arquivo",
        type=['log', 'txt', 'evtx', 'conf', 'php', 'asp', 'jsp', 'py']
    )
    
    if arquivo and st.button("🔬 Analisar Arquivo", type="primary"):
        with st.spinner("Analisando padrões suspeitos..."):
            conteudo = arquivo.getvalue().decode('utf-8', errors='ignore')
            
            with st.expander("👁️ Preview do arquivo (primeiras 50 linhas)"):
                linhas_preview = '\n'.join(conteudo.split('\n')[:50])
                st.text(linhas_preview)
            
            if tipo_arquivo == "Log de Servidor Web (Apache/Nginx)":
                resultados = analisar_log_web(conteudo)
                
                if resultados:
                    st.error(f"🚨 **{len(resultados)} possíveis ataques detectados!**")
                    df_resultados = pd.DataFrame(resultados)
                    st.dataframe(df_resultados, use_container_width=True)
                    
                    # Registrar no histórico
                    adicionar_ao_historico(
                        tipo="📁 Log Analysis",
                        descricao=f"{len(resultados)} ataques detectados",
                        detalhes=f"Arquivo: {arquivo.name} | Tipos: {set([r['tipo_ataque'] for r in resultados[:5]])}",
                        criticidade="Alta"
                    )
                    
                    st.subheader("📊 Estatísticas por tipo de ataque")
                    df_stats = df_resultados['tipo_ataque'].value_counts().reset_index()
                    df_stats.columns = ['Tipo de Ataque', 'Quantidade']
                    st.bar_chart(df_stats.set_index('Tipo de Ataque'))
                else:
                    st.success("✅ Nenhum padrão de ataque encontrado")
                    adicionar_ao_historico(
                        tipo="📁 Log Analysis",
                        descricao="Análise de log",
                        detalhes=f"Arquivo: {arquivo.name} | Nenhum ataque detectado",
                        criticidade="Baixa"
                    )
            
            elif tipo_arquivo == "Qualquer arquivo (buscar IoCs)":
                ips = re.findall(r'\d+\.\d+\.\d+\.\d+', conteudo)
                ips_unicos = list(set(ips))
                
                if ips_unicos:
                    st.subheader(f"🌐 {len(ips_unicos)} IPs encontrados")
                    for ip in ips_unicos[:10]:
                        st.code(ip)
                    
                    adicionar_ao_historico(
                        tipo="🔍 IoC Scan",
                        descricao=f"{len(ips_unicos)} IPs encontrados",
                        detalhes=f"Arquivo: {arquivo.name} | IPs: {', '.join(ips_unicos[:3])}",
                        criticidade="Média"
                    )
                else:
                    st.info("Nenhum IP encontrado no arquivo")

# ============================================
# RODAPÉ
# ============================================
st.markdown("---")
st.markdown("""
<div style='text-align: center; padding: 20px;'>
    <p>🛡️ Ferramenta de Detecção Baseada nos Playbooks de Resposta a Incidentes</p>
    <p>📋 Referências: Apêndices A, B, C, D</p>
    <p>🎯 Resposta a Incidentes e Forense</p>
    <p>👩‍💻 Residente: Elzilene Montanha Machado</p>
</div>
""", unsafe_allow_html=True)