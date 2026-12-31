CREATE PROCEDURE dbo.SIIAC2_exec_carga_lote_RL97
 @ultimo int, @pausa bit=0, @memMinMB int=1024, @logMaxPct int=85, @leituraMaxMs int=500, @estaveis int=3, @reserveMB int=32, @bytesRow int=2048, @retries int=8
AS
BEGIN
 SET NOCOUNT ON;
 SET XACT_ABORT ON;
 IF DB_NAME()<>'SIIAC_Lab_Dest' OR @@TRANCOUNT<>0 OR @ultimo IS NULL OR @ultimo NOT BETWEEN 0 AND 1000000
 OR ISNULL(@memMinMB,0)<1 OR ISNULL(@logMaxPct,0) NOT BETWEEN 1 AND 100 OR ISNULL(@leituraMaxMs,0)<1 OR ISNULL(@estaveis,0) NOT BETWEEN 1 AND 100
 THROW 51101,'Invalid parameters',1;
 DECLARE @ini int=@ultimo+1,@fim int,@link sysname,@q nvarchar(4000),@cmd nvarchar(max),@rows int,@rc int,
 @size int=25000,@last int=0,@ok int=0,@next int,@mem bigint,@pressure int,@log decimal(7,3),@ms int,@reason int,@t datetime2;
 SELECT TOP(1) @last=fim,@size=proximo,@ok=estavel FROM dbo.RL97_marco ORDER BY fim DESC;
 IF @ultimo<@last OR @last=1000000 RETURN 0;
 IF @ultimo<>@last THROW 51102,'Gap',1;
 DECLARE @ate int;
 SELECT @ate=MAX(seq) FROM #fonte;
 SET @fim=IIF(@ultimo<400000 AND @ultimo+@size>400000,400000,IIF(@ultimo+@size>1000000,1000000,@ultimo+@size));
 IF @reserveMB IS NULL OR @reserveMB NOT BETWEEN 8 AND 4096 OR @bytesRow IS NULL OR @bytesRow NOT BETWEEN 512 AND 65536 OR @retries IS NULL OR @retries NOT BETWEEN 0 AND 30 THROW 51210,'Guard parameters',1;
 DECLARE @cap bigint,@used bigint,@need bigint=CONVERT(bigint,@reserveMB)*1048576+CONVERT(bigint,@bytesRow)*(@fim-@ini+1),@attempt int=0;
 WHILE 1=1
 BEGIN
 SELECT @cap=total_log_size_in_bytes,@used=used_log_space_in_bytes FROM sys.dm_db_log_space_usage;
 IF @cap IS NULL OR @used IS NULL THROW 51211,'Log visibility',1;
 IF (@used+@need)*100<=@cap*@logMaxPct BREAK;
 IF @attempt>=@retries THROW 51212,'Log capacity',1;
 IF @attempt IN (0,4) AND DATABASEPROPERTYEX(DB_NAME(),'Recovery')='SIMPLE' CHECKPOINT;
 WAITFOR DELAY '00:00:01';
 SET @attempt+=1;
 END;
 BEGIN TRY
 IF @ate IS NULL OR @ini>@ate
 BEGIN
 -- Session-local, bounded to one 25k window, never used as a checkpoint.
 SET @ate=IIF(@ini+24999>1000000,1000000,@ini+24999);
 TRUNCATE TABLE #fonte;
 SET @t=SYSUTCDATETIME();
 ;WITH d AS (SELECT x FROM (VALUES(0),(1),(2),(3),(4),(5),(6),(7),(8),(9))v(x)),
 n AS (SELECT @ini+a.x+10*b.x+100*c.x+1000*e.x+10000*f.x i FROM d a CROSS JOIN d b CROSS JOIN d c CROSS JOIN d e CROSS JOIN (VALUES(0),(1),(2))f(x))
 INSERT #fonte SELECT i,RIGHT('0000000'+CONVERT(varchar(7),i),7),f02,f03,f04,f05,f06,f07,f08,f09,f10,f11,f12,f13,f14,f15,f16,f17,f18
 FROM n JOIN dbo.RL97_profiles z ON z.k=(i-1)%64 WHERE i<=@ate OPTION(MAXDOP 1);
 IF @@ROWCOUNT<>@ate-@ini+1 THROW 51105,'Incomplete source',1;
 SET @ms=DATEDIFF(millisecond,@t,SYSUTCDATETIME());
 END
 ELSE SET @ms=0;
 IF @fim>@ate SET @fim=@ate;
 SET @rows=2*(@fim-@ini+1);
 BEGIN TRAN;
 EXEC @rc=sys.sp_getapplock @Resource='RL97_carga',@LockMode='Exclusive',@LockOwner='Transaction',@LockTimeout=10000;
 IF @rc<0 THROW 51106,'Lock unavailable',1;
 IF ISNULL((SELECT MAX(fim) FROM dbo.RL97_marco),0)<>@ultimo BEGIN COMMIT; RETURN 0; END;
 SELECT @cap=total_log_size_in_bytes,@used=used_log_space_in_bytes FROM sys.dm_db_log_space_usage;
 IF @cap IS NULL OR @used IS NULL OR (@used+@need)*100>@cap*@logMaxPct
 BEGIN ROLLBACK; THROW 51212,'Log capacity',1; END;
 SET @rows=0;
 SELECT DISTINCT f01 INTO #keys97 FROM #fonte WHERE seq BETWEEN @ini AND @fim AND f02>='20261101' AND f02<'20261201';
 IF @@ROWCOUNT<>@fim-@ini+1 THROW 51110,'Key range mismatch',1;
 CREATE UNIQUE CLUSTERED INDEX ix_key ON #keys97(f01);
 INSERT dbo.RL97_p1 SELECT v.f01,CASE WHEN r.j=2 THEN CONVERT(date,'20250101',112) ELSE v.f02 END,v.f03,v.f04,v.f05,v.f07,v.f08,v.f14,v.f10,v.f11,r.j FROM #fonte v JOIN #keys97 k ON k.f01=v.f01 CROSS JOIN (VALUES(1),(2),(3)) r(j) WHERE (r.j=1 OR (r.j=2 AND v.seq%100=0)) OPTION(MAXDOP 1);
 SET @rows+=@@ROWCOUNT;
 INSERT dbo.RL97_p2 SELECT v.f01,v.f17,v.f18,r.j FROM #fonte v JOIN #keys97 k ON k.f01=v.f01 CROSS JOIN (VALUES(1),(2),(3)) r(j) WHERE (r.j=1) OPTION(MAXDOP 1);
 SET @rows+=@@ROWCOUNT;
 INSERT dbo.RL97_c SELECT v.f01,v.f16,r.j FROM #fonte v JOIN #keys97 k ON k.f01=v.f01 CROSS JOIN (VALUES(1),(2),(3)) r(j) WHERE (r.j=1 AND v.f16 IS NOT NULL) OPTION(MAXDOP 1);
 SET @rows+=@@ROWCOUNT;
 INSERT dbo.RL97_m SELECT v.f01,v.f03,v.f04,v.f05,v.f10,v.f11,r.j FROM #fonte v JOIN #keys97 k ON k.f01=v.f01 CROSS JOIN (VALUES(1),(2),(3)) r(j) WHERE (v.seq%2=0) OPTION(MAXDOP 1);
 SET @rows+=@@ROWCOUNT;
 INSERT dbo.RL97_a SELECT v.f01,r.j FROM #fonte v JOIN #keys97 k ON k.f01=v.f01 CROSS JOIN (VALUES(1),(2),(3)) r(j) WHERE (r.j=1 AND v.seq%5=0) OPTION(MAXDOP 1);
 SET @rows+=@@ROWCOUNT;
 SELECT @mem=available_physical_memory_kb/1024,@pressure=system_low_memory_signal_state FROM sys.dm_os_sys_memory;
 SELECT @log=used_log_space_in_percent FROM sys.dm_db_log_space_usage;
 IF @mem IS NULL OR @pressure IS NULL OR @log IS NULL THROW 51107,'No telemetry',1;
 SET @reason=IIF(@mem<@memMinMB OR @pressure=1,1,0)+IIF(@log>=@logMaxPct,2,0)+IIF(@ms>=@leituraMaxMs,4,0);
 SET @ok=IIF(@reason=0 AND @ms<=@leituraMaxMs*0.8 AND @log<=@logMaxPct-5 AND @mem>=@memMinMB*1.1,@ok+1,0);
 SET @next=CASE WHEN @reason<>0 THEN CASE @size WHEN 25000 THEN 10000 WHEN 10000 THEN 5000 ELSE 1000 END
 WHEN @ok>=@estaveis THEN CASE @size WHEN 1000 THEN 5000 WHEN 5000 THEN 10000 ELSE 25000 END ELSE @size END;
 IF @ok>=@estaveis SET @ok=0;
 INSERT dbo.RL97_marco VALUES(@ini,@fim,@size,@next,@ok,@rows,@mem,@pressure,@log,@ms,@reason,HOST_ID(),SYSUTCDATETIME());
 IF @pausa=1 BEGIN WAITFOR DELAY '00:00:30'; THROW 51108,'Not interrupted',1; END;
 COMMIT;
 END TRY
 BEGIN CATCH
 IF XACT_STATE()<>0 ROLLBACK;
 IF ERROR_NUMBER()<>51212 INSERT dbo.RL97_auditoria VALUES(@ultimo,ERROR_NUMBER(),SYSUTCDATETIME());
 THROW;
 END CATCH
END
