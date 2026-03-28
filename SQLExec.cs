using System.Text;
using Microsoft.SqlServer.Server;
using System.Data.SqlTypes;
using System.Diagnostics;

/* 
Compilation: mcs -platform:x64 SQLExec.cs -target:library -platform:x64 -r:System.Data.dll
*/

public class SqlExec
    {
    [Microsoft.SqlServer.Server.SqlProcedure]
    public static void CmdExec(SqlString command)
    {

        ProcessStartInfo startInfo = new ProcessStartInfo();
        startInfo.FileName = "C:\\Windows\\System32\\cmd.exe";
        startInfo.Arguments = "/c " + command.ToString();
        startInfo.RedirectStandardError = true;
        startInfo.RedirectStandardOutput = true;
        startInfo.CreateNoWindow = true;
        startInfo.UseShellExecute = false;

        using (Process process = Process.Start(startInfo))
        {
            process.StartInfo = startInfo;
            process.Start();

            StringBuilder output = new StringBuilder();
            output.Append(process.StandardOutput.ReadToEnd());
            output.Append(process.StandardError.ReadToEnd());

            SqlDataRecord stdOut = new SqlDataRecord(new SqlMetaData("stdOut", System.Data.SqlDbType.NVarChar, 4000));
            SqlContext.Pipe.SendResultsStart(stdOut);
            stdOut.SetString(0, output.ToString());
            SqlContext.Pipe.SendResultsRow(stdOut);
            SqlContext.Pipe.SendResultsEnd();

            process.WaitForExit();
        }
    }
}

