# Noteri · #42 e #213

Regras consultadas em 8b1314b304b4a2f4ae1ea5d21da1f8b0225ac294. Recuperador 612cb810c00c59dad09693d09ec6dd17971bd84e. Revalidar a origem e a revisão antes de cada execução.

## Integração no Linux

O supervisor autorizado existente entrega uma conexão Unix já aceita a serve_validator213 com o controlador real e os valores confiáveis source_sha e machine_digest. O instalador não cria um serviço. O canal /run/pc24x7/validator213.sock precisa de proprietário root e acesso restrito à conta dedicada. Não elevar privilégios nem alterar permissões para habilitá-lo. Sem provedor autorizado, parar.

Na sessão da conta pc24x7-validator, a entrada de scripts/noteri_runner_reregister.py usa --install-linux-validator --confirm REGISTER-NOTERI-LINUX-213 --source-sha REVISAO --machine-digest RESUMO. Usar os 40 caracteres da revisão aprovada e o SHA-256 da identidade Linux sem quebra de linha. A confirmação seleciona a operação e não concede autorização.

O protocolo pc24x7/validator213/v1 usa uma mensagem JSON por linha. A reserva exclusiva cobre repositório, nome, etiqueta, máquina e revisão. O controlador valida a origem do pacote e a separação de conta, diretórios, credenciais e hospedeiro antes da consulta. Uma máquina virtual no Noteri não demonstra separação física do Noteri. Se for exigido outro equipamento, bloquear até atestado independente. O provedor deve impedir tarefas de outras origens, manter a reserva durante a operação e devolver verdadeiro somente após confirmar uma única instância. Não reiniciar processos. A credencial de cadastro é efêmera e não autoriza a recuperação.

## Aceite operacional

1. Confirmar cadastro remoto único, marcador local compatível e três ciclos sem registro ou processo adicional. Conferir equipamento em inventário independente.
2. Executar validate213 uma vez por revisão no Linux próprio. Rejeitar execução parcial, repetida ou no executor Windows 21.
3. TX213_CONFIRMED_READONLY confirma a leitura dos três arquivos. BLOCKED_OTHER_SOURCE compara o recibo anterior com a origem legada. Nenhum dos dois libera escrita. Exigir aprovação independente e recibo autenticado de escrita da sessão para a transação 39cb29a9 completa conforme RECOVERY_BINDING.
4. Arquivar exclusivamente pela #42. Reler arquivo, ausência do registro ativo, recibo e sete arquivos. Repetir sem mudança. Em divergência suspender e preservar evidências.
5. Mediante autorização própria, atualizar o supervisor na tarefa existente com cópia de segurança e reversão. Conferir versão em uso e NORMAL → ESTUDO → NORMAL. Sem reiniciar serviços.
6. Para TODO-69, exigir certificação em executores próprios, captura autenticada do Lenovo e releitura independente pelo 954. Comparar versão e resumo do arquivo instalado. Não promover automaticamente.

O teste local de comunicação usa cadastro fictício. Não comprova instalação nem acesso físico.
