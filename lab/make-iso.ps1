# Packs a folder into an ISO image with the Windows built-in component.
param([Parameter(Mandatory)][string]$Folder, [Parameter(Mandatory)][string]$Iso)
Add-Type -TypeDefinition @'
using System; using System.IO; using System.Runtime.InteropServices.ComTypes;
public static class IsoWriter {
    public static void Save(object stream, string path) {
        var s = (IStream)stream; var buf = new byte[1 << 20];
        var read = System.Runtime.InteropServices.Marshal.AllocHGlobal(4);
        using (var f = File.Create(path))
            while (true) {
                s.Read(buf, buf.Length, read);
                int n = System.Runtime.InteropServices.Marshal.ReadInt32(read);
                if (n == 0) break;
                f.Write(buf, 0, n);
            }
        System.Runtime.InteropServices.Marshal.FreeHGlobal(read);
    }
}
'@
$image = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
$image.FileSystemsToCreate = 3   # ISO 9660 and Joliet
$image.VolumeName = 'LAB'
$image.FreeMediaBlocks = 0
$image.Root.AddTree((Resolve-Path $Folder).Path, $false)
[IsoWriter]::Save($image.CreateResultImage().ImageStream, $Iso)
"$Iso $((Get-Item $Iso).Length) bytes"
