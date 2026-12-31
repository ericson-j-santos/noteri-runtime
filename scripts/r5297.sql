CREATE PROCEDURE dbo.SIIAC2_exec_carga_lote_R5297_1
 @ultimo int, @pausa bit=0, @memMinMB int=1024, @logMaxPct int=85, @leituraMaxMs int=500, @estaveis int=3
AS
BEGIN
 SET NOCOUNT ON;
 SET XACT_ABORT ON;
 IF DB_NAME()<>'SIIAC_Lab_Dest' OR @@TRANCOUNT<>0 OR @ultimo IS NULL OR @ultimo NOT BETWEEN 0 AND 1000000
 OR ISNULL(@memMinMB,0)<1 OR ISNULL(@logMaxPct,0) NOT BETWEEN 1 AND 100 OR ISNULL(@leituraMaxMs,0)<1 OR ISNULL(@estaveis,0) NOT BETWEEN 1 AND 100
 THROW 51101,'Invalid parameters',1;
 DECLARE @ini int=@ultimo+1,@fim int,@link sysname,@q nvarchar(4000),@cmd nvarchar(max),@rows int,@rc int,
 @size int=25000,@last int=0,@ok int=0,@next int,@mem bigint,@pressure int,@log decimal(7,3),@ms int,@reason int,@t datetime2;
 SELECT TOP(1) @last=fim,@size=proximo,@ok=estavel FROM dbo.R5297_1_marco ORDER BY fim DESC;
 IF @ultimo<@last OR @last=1000000 RETURN 0;
 IF @ultimo<>@last THROW 51102,'Gap',1;
 DECLARE @ate int;
 SELECT @ate=MAX(contrato) FROM #fonte;
 SET @fim=IIF(@ultimo<400000 AND @ultimo+@size>400000,400000,IIF(@ultimo+@size>1000000,1000000,@ultimo+@size));
 BEGIN TRY
 IF @ate IS NULL OR @ini>@ate
 BEGIN
 -- Session-local, bounded to one 25k window, never used as a checkpoint.
 SET @ate=IIF(@ini+24999>1000000,1000000,@ini+24999);
 TRUNCATE TABLE #fonte;
 SELECT @link=MIN(name) FROM sys.servers WHERE is_linked=1 AND is_data_access_enabled=1 AND provider='MSOLEDBSQL'
 AND data_source IN ('localhost','.','(local)','127.0.0.1',@@SERVERNAME,'tcp:localhost','tcp:127.0.0.1','127.0.0.1,1433','localhost,1433',convert(nvarchar(128),SERVERPROPERTY('MachineName'))) HAVING COUNT(*)=1;
 IF @link IS NULL THROW 51004,'Vinculo ausente ou ambiguo',1;
 SET @q=N'WITH d AS (SELECT x FROM (VALUES(0),(1),(2),(3),(4),(5),(6),(7),(8),(9))v(x)),
 n AS (SELECT '+CONVERT(nvarchar(10),@ini)+N'+a.x+10*b.x+100*c.x+1000*e.x+10000*f.x i FROM d a CROSS JOIN d b CROSS JOIN d c CROSS JOIN d e CROSS JOIN (VALUES(0),(1),(2))f(x))
 SELECT i contrato,i%7 motivo,1 tipo,2026 ano,i%11 unidade,CASE WHEN i%3=0 THEN NULL ELSE 8 END detalhe,COUNT(*) qtd
 FROM n CROSS JOIN (VALUES(1),(2),(3)) r(k) WHERE (i%2=0 OR k=1) AND i<='+CONVERT(nvarchar(10),@ate)+N'
 AND EXISTS(SELECT 1 FROM [SIIAC_Lab_RO].sys.tables WHERE is_ms_shipped=0) GROUP BY i OPTION(MAXDOP 1)';
 SET @cmd=N'INSERT #fonte WITH (TABLOCK) SELECT * FROM OPENQUERY('+QUOTENAME(@link)+N','''+@q+N''')';

 SET @t=SYSUTCDATETIME();
 EXEC sys.sp_executesql @cmd;
 SET @ms=DATEDIFF(millisecond,@t,SYSUTCDATETIME());
 -- The five attributes of this lab fixture are functions of contrato.
 -- Every ID in the range must have exactly one group and the expected count.
 DECLARE @ids int,@invalid int;
 SELECT @rows=SUM(qtd),@ids=COUNT(*),
 @invalid=SUM(CASE WHEN contrato BETWEEN @ini AND @ate AND qtd=IIF(contrato%2=0,3,1) THEN 0 ELSE 1 END)
 FROM #fonte OPTION(MAXDOP 1);
 IF @ids<>@ate-@ini+1 OR @rows<>2*(@ate-@ini+1) OR @invalid<>0
 THROW 51105,'Source incomplete',1;
 END
 ELSE SET @ms=0;
 IF @fim>@ate SET @fim=@ate;
 SET @rows=2*(@fim-@ini+1);
 BEGIN TRAN;
 EXEC @rc=sys.sp_getapplock @Resource='R5297_1_carga',@LockMode='Exclusive',@LockOwner='Transaction',@LockTimeout=10000;
 IF @rc<0 THROW 51106,'Lock unavailable',1;
 IF ISNULL((SELECT MAX(fim) FROM dbo.R5297_1_marco),0)<>@ultimo BEGIN COMMIT; RETURN 0; END;
 INSERT dbo.R5297_1_dados WITH (TABLOCK)
 SELECT contrato,motivo,tipo,ano,unidade,detalhe FROM #fonte
 CROSS JOIN (VALUES(1),(2),(3)) r(k) WHERE contrato BETWEEN @ini AND @fim AND k<=qtd OPTION(MAXDOP 1);
 IF @@ROWCOUNT<>@rows THROW 51109,'Expansion failed',1;
 SELECT @mem=available_physical_memory_kb/1024,@pressure=system_low_memory_signal_state FROM sys.dm_os_sys_memory;
 SELECT @log=used_log_space_in_percent FROM sys.dm_db_log_space_usage;
 IF @mem IS NULL OR @pressure IS NULL OR @log IS NULL THROW 51107,'No telemetry',1;
 SET @reason=IIF(@mem<@memMinMB OR @pressure=1,1,0)+IIF(@log>=@logMaxPct,2,0)+IIF(@ms>=@leituraMaxMs,4,0);
 SET @ok=IIF(@reason=0 AND @ms<=@leituraMaxMs*0.8 AND @log<=@logMaxPct-5 AND @mem>=@memMinMB*1.1,@ok+1,0);
 SET @next=CASE WHEN @reason<>0 THEN CASE @size WHEN 25000 THEN 10000 WHEN 10000 THEN 5000 ELSE 1000 END
 WHEN @ok>=@estaveis THEN CASE @size WHEN 1000 THEN 5000 WHEN 5000 THEN 10000 ELSE 25000 END ELSE @size END;
 IF @ok>=@estaveis SET @ok=0;
 INSERT dbo.R5297_1_marco VALUES(@ini,@fim,@size,@next,@ok,@rows,@mem,@pressure,@log,@ms,@reason,HOST_ID(),SYSUTCDATETIME());
 IF @pausa=1 BEGIN WAITFOR DELAY '00:00:30'; THROW 51108,'Not interrupted',1; END;
 COMMIT;
 END TRY
 BEGIN CATCH
 IF XACT_STATE()<>0 ROLLBACK;
 INSERT dbo.R5297_1_auditoria VALUES(@ultimo,ERROR_NUMBER(),SYSUTCDATETIME());
 THROW;
 END CATCH
END
