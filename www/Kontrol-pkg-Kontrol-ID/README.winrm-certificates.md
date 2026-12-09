# Renovação dos certificados WinRM do Kontrol-ID

Em **Services → Kontrol-ID → Status and Enrollment**, consulte **WinRM certificates**.
A CA assina os certificados. O cliente WinRM fica no Kontrol. Cada estação tem
seu próprio certificado de servidor, com chave privada gerada no Windows.

| Certificado | Validade para novas emissões | Responsável pela renovação |
| --- | --- | --- |
| CA interna criada pelo pacote | 7.300 dias | Administrador |
| Cliente WinRM gerenciado pelo Kontrol-ID | Até 3.650 dias | Kontrol-ID, a partir de 180 dias do vencimento |
| Servidor WinRM da estação | Até 3.650 dias | Administrador com o Provisioner |

A emissão reserva pelo menos um dia antes do vencimento da CA. Os novos prazos
valem na emissão e na renovação. As datas dos certificados existentes continuam
as mesmas. Planeje a distribuição de uma nova CA antes de retirar a antiga.
Se restarem 180 dias ou menos de validade útil para o próximo certificado, o
Kontrol-ID avisa o administrador e suspende a rotação automática do cliente.

## Renovar uma estação

1. Em **Review station certificates**, ordene por **Certificate expires** e localize a estação.
   **Mark for renewal** é um lembrete na GUI. A marcação é opcional e não envia comandos à estação.
   Cadastros antigos sem data aparecem como **Unknown** até a próxima emissão.
2. Baixe o Provisioner configurado no próprio Kontrol e execute-o como administrador no Windows.
   Use as credenciais administrativas do Kontrol e clique em **Renovar certificado**.
   O Provisioner usa o ID e o comentário cadastrados localmente. A conta técnica, seu SID e
   sua senha permanecem iguais. **Autorizar e configurar** também refaz a configuração
   da conta e do WinRM e pode trocar a senha técnica.
3. Aguarde a confirmação e confira a nova data na GUI. A marca de renovação é limpa
   automaticamente. O Windows não recebe um agente nem uma tarefa agendada de renovação.

O Kontrol exige a prova da chave anterior e valida o novo certificado no IP de origem
com TLS, nome, CA, impressão digital e uma consulta de leitura a `Win32_ComputerSystem`.
O nome da estação e o identificador da resposta devem corresponder à solicitação.
É possível renovar sem usuário conectado. O Kontrol só substitui o registro após a confirmação.

Se o helper retornar o hostname e o WinRM indicar HTTP 500 com código interno
`0x80338106`, confira o acesso da conta técnica ao WMI. Em instalações antigas,
execute o Provisioner 0.6.0.103 ou posterior e use **Autorizar e configurar**.
Essa ação garante a associação aos grupos locais Usuários e Usuários de Gerenciamento
Remoto pelos respectivos SIDs. O logon interativo e o RDP continuam bloqueados para
a conta técnica. **Renovar certificado** preserva a conta e suas permissões.

O cadastro inicial também testa a leitura WMI em conjunto com o Kontrol atualizado.
Se a conta for excluída e recriada em seguida, ela recebe um novo SID. No Windows 11
de laboratório, o WMI chegou a retornar `0x80041003` até a reinicialização do serviço
WMI, mesmo com o SID novo na ACL. Se esse erro persistir, programe a reinicialização
do Windows e repita **Autorizar e configurar**. O Provisioner não reinicia o WMI.
Prefira reparar o cadastro existente a removê-lo para reinstalar.

Se a verificação for recusada, o Provisioner tenta restaurar o certificado anterior.
Se a resposta se perder e a confirmação ficar pendente, preserve os dois certificados,
confira a conectividade entre o Kontrol e a porta HTTPS do WinRM e repita **Renovar certificado**.
O token de confirmação é válido por 15 minutos. Uma nova execução requer autorização do administrador.

## Acompanhamento no Kontrol

O próprio appliance executa a verificação diária às 03h17, no horário local.
Os avisos agrupam certificados com validade desconhecida, vencidos ou com até
180, 90 e 30 dias restantes. O mesmo resumo não é reenviado enquanto permanecer igual.
A rotação automática do cliente mantém a referência, o emissor e o assunto e gera
uma chave nova. A CA e os certificados das estações exigem intervenção administrativa.
