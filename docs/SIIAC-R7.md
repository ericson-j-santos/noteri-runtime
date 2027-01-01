# SIIAC R7.0 · laboratório #97

Entrada → base sintética imutável e alterações consolidadas por chave → cinco consultas locais. Requer Windows no destino autorizado, Python com pyodbc, ODBC 18, conexão local integrada e vínculo remoto existente com certificado fixado. A conta remota precisa somente de leitura. O pacote não concede privilégios.

## 01 Parâmetros

Use DEFAULT em scripts/siiac_r7.py como referência. Cada comando aceita --config perfil.json com as substituições. Exemplo para um ensaio novo em espaço separado

    {"tag":"R7Ensaio02","memory_mb":1536,"levels":[1000,5000,10000,25000]}

Não guardar credenciais no perfil. Manter a mesma configuração durante a retomada. Atualizar expected_version e expected somente com prova independente de uma origem estável. O perfil padrão corresponde ao corte 4707. A comparação serializa os campos ASCII da massa fictícia em ordem de contrato e ocorrência, com ~ para nulos, | entre campos e LF por linha. Não aplicar esse formato a dados arbitrários.

## 02 Processamento

    python -I -B scripts/siiac_r7.py install
    python -I -B scripts/siiac_r7.py run
    python -I -B scripts/siiac_r7.py status
    python -I -B scripts/siiac_r7.py verify

Para regressão integrada usar regress seguido de verify em processo separado. No fluxo physical-e2e.yml da ramificação de laboratório, selecionar siiac-log e informar em fixture o identificador completo da revisão atual para selecionar R7. Conferir a execução do trabalho siiac-r7. A instalação é transacional e recusa divergências de configuração ou módulos. A rotina recebe sufixo do perfil para preservar o executor oficial.

Em espaço vazio, regress repete a instalação, força erro 52707 antes da confirmação, verifica reversão e auditoria, encerra o subprocesso com código 73 após o marco configurado e retoma pelo supervisor. Com dados existentes, retoma e testa repetição, sem apagar o histórico. Em um perfil vazio de um milhão de contratos, regress também encerra o supervisor após a metade da carga e verifica o processo que gravou o lote seguinte.

O comando run e a retomada de regress iniciam o monitor externo por sessão. O monitor mantém um bloqueio exclusivo por perfil no SQL Server. Se o supervisor terminar de forma abrupta, o monitor espera restart_delay (3 segundos) e inicia outro processo até restart_limit vezes (3 por padrão). Erros tratados pelo supervisor encerram a execução com código 78 quando as tentativas internas não se aplicam ou se esgotam. O monitor não repete esses erros.

retry_seconds vale 2400 segundos a partir do início do monitor. O prazo limita novas tentativas e reinícios, sem interromper um lote saudável. Reiniciar o supervisor não renova o prazo. O perfil antigo de 1200 segundos permanece legível com o novo padrão quando os demais parâmetros da assinatura coincidem. Se o monitor, o computador ou o trabalho inteiro parar, execute run novamente com o mesmo perfil. Não há serviço residente instalado.

 A repetição de falhas físicas da rede e do serviço exige ensaio separado.

Em status, metrics contém memória física livre mínima em MiB, pico de uso percentual do log amostrado, soma de milissegundos de leitura da base, menor e maior lote solicitado. log_mb mede capacidade do log em MiB. Em batch, reason soma 1 para pressão de memória, 2 para log e 4 para demora. A tabela cuts mostra versões aplicadas. stage preserva os dados de cada corte. Exclusões da origem são marcadas como inativas. A comparação final exige intervalos contínuos, nenhuma alteração pendente e cinco contagens e assinaturas iguais às da origem. Não liberar com divergência.
