CREATE PROCEDURE dbo.SIIAC2_exec_carga_lote
 @lote int, @tamanho int=5000, @total int=100000, @pausa bit=0
AS
BEGIN
 SET NOCOUNT ON;
 SET XACT_ABORT ON;
 IF DB_NAME()<>N'SIIAC_Lab_Dest' OR @@TRANCOUNT<>0 OR @lote IS NULL OR @tamanho IS NULL OR @total IS NULL OR @lote NOT BETWEEN 1 AND 100000 OR @tamanho NOT BETWEEN 1 AND 10000 OR @total NOT BETWEEN 1 AND 100000
 THROW 51001,'Parametros ou ambiente invalidos',1;
 DECLARE @ini int=(@lote-1)*@tamanho+1,@fim int=IIF(@lote*@tamanho>@total,@total,@lote*@tamanho),
 @link sysname,@q nvarchar(4000),@cmd nvarchar(max),@rows int,@rc int;
 IF @ini>@fim THROW 51002,'Faixa invalida',1;
 IF EXISTS(SELECT 1 FROM dbo.R397_marco WHERE tamanho<>@tamanho OR total<>@total)
 THROW 51003,'Configuracao divergente',1;
 IF EXISTS(SELECT 1 FROM dbo.R397_marco WHERE lote=@lote) RETURN 0;
 BEGIN TRY
 SELECT @link=MIN(name) FROM sys.servers WHERE is_linked=1 AND is_data_access_enabled=1 AND provider='MSOLEDBSQL'
 AND data_source IN ('localhost','.','(local)','127.0.0.1',@@SERVERNAME,'tcp:localhost','tcp:127.0.0.1','127.0.0.1,1433','localhost,1433',convert(nvarchar(128),SERVERPROPERTY('MachineName'))) HAVING COUNT(*)=1;
 IF @link IS NULL THROW 51004,'Vinculo ausente ou ambiguo',1;
 CREATE TABLE #fonte(contrato int NOT NULL,motivo int,tipo int,ano int,unidade int,detalhe int);
 SET @q=N'WITH d AS (SELECT x FROM (VALUES(0),(1),(2),(3),(4),(5),(6),(7),(8),(9))v(x)),
 n AS (SELECT '+CONVERT(nvarchar(10),@ini)+N'+a.x+10*b.x+100*c.x+1000*e.x i FROM d a CROSS JOIN d b CROSS JOIN d c CROSS JOIN d e)
 SELECT i contrato,i%7 motivo,1 tipo,2026 ano,i%11 unidade,CASE WHEN i%3=0 THEN NULL ELSE 8 END detalhe
 FROM n CROSS JOIN (VALUES(1),(2),(3)) r(k) WHERE (i%2=0 OR k=1) AND i<='+CONVERT(nvarchar(10),@fim)+N'
 AND EXISTS(SELECT 1 FROM [SIIAC_Lab_RO].sys.tables WHERE is_ms_shipped=0)';
 SET @cmd=N'INSERT #fonte SELECT * FROM OPENQUERY('+QUOTENAME(@link)+N','''+@q+N''')';
 EXEC sys.sp_executesql @cmd;
 SELECT @rows=COUNT(*) FROM #fonte;
 IF (SELECT COUNT(DISTINCT contrato) FROM #fonte)<>@fim-@ini+1 OR EXISTS(SELECT contrato FROM #fonte GROUP BY contrato HAVING contrato NOT BETWEEN @ini AND @fim OR COUNT(*)<>CASE WHEN contrato%2=0 THEN 3 ELSE 1 END)
 THROW 51005,'Faixa incompleta',1;
 BEGIN TRAN;
 EXEC @rc=sys.sp_getapplock @Resource='R397_carga',@LockMode='Exclusive',@LockOwner='Transaction',@LockTimeout=10000;
 IF @rc<0 THROW 51006,'Reserva indisponivel',1;
 IF EXISTS(SELECT 1 FROM dbo.R397_marco WHERE tamanho<>@tamanho OR total<>@total) THROW 51003,'Configuracao divergente',1;
 IF EXISTS(SELECT 1 FROM dbo.R397_marco WHERE lote=@lote) BEGIN COMMIT; RETURN 0; END;
 IF @lote<>1+ISNULL((SELECT MAX(lote) FROM dbo.R397_marco),0) THROW 51007,'Fora de ordem',1;
 INSERT dbo.R397_dados SELECT * FROM #fonte;
 INSERT dbo.R397_marco VALUES(@lote,@tamanho,@total,@rows,HOST_ID(),SYSUTCDATETIME());
 IF @pausa=1
 BEGIN
 SET CONTEXT_INFO 0x523339374641494C;
 WAITFOR DELAY '00:00:30';
 THROW 51008,'Interrupcao nao ocorreu',1;
 END;
 COMMIT;
 RETURN 0;
 END TRY
 BEGIN CATCH
 IF XACT_STATE()<>0 ROLLBACK;
 INSERT dbo.R397_auditoria VALUES(@lote,ERROR_NUMBER(),SYSUTCDATETIME());
 THROW;
 END CATCH
END
