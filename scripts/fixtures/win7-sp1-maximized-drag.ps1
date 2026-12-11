# Run only in the original, isolated Windows 7 SP1 reference guest.
$ErrorActionPreference = 'Stop'
try {
Add-Type -Language CSharpVersion3 -ReferencedAssemblies System.Windows.Forms,System.Drawing -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;
public class PlacementProbe {
 [StructLayout(LayoutKind.Sequential)] public struct RECT { public int left,top,right,bottom; }
 [StructLayout(LayoutKind.Sequential)] public struct POINT { public int x,y; }
 [StructLayout(LayoutKind.Sequential)] public struct WP {
  public int length,flags,showCmd; public POINT min,max; public RECT normal;
 }
 [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr w,out RECT r);
 [DllImport("user32.dll")] static extern bool GetWindowPlacement(IntPtr w,ref WP p);
 [DllImport("user32.dll")] static extern bool MoveWindow(IntPtr w,int x,int y,int width,int height,bool repaint);
 [DllImport("user32.dll")] static extern bool SetForegroundWindow(IntPtr w);
 [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
 [DllImport("user32.dll")] static extern bool ShowWindow(IntPtr w,int command);
 [DllImport("user32.dll")] static extern bool SetCursorPos(int x,int y);
 [DllImport("user32.dll")] static extern void mouse_event(int flags,int dx,int dy,int data,UIntPtr extra);
 [DllImport("user32.dll")] static extern void keybd_event(byte key,byte scan,int flags,UIntPtr extra);
 static int[] Rect(RECT r) { return new int[]{r.left,r.top,r.right-r.left,r.bottom-r.top}; }
 static object Capture(IntPtr w,string name) {
  RECT r; WP p=new WP(); p.length=Marshal.SizeOf(p);
  if(!GetWindowRect(w,out r)||!GetWindowPlacement(w,ref p)) throw new Exception("window query failed");
  return new {name=name,bounds=Rect(r),normal=Rect(p.normal),show=p.showCmd,foreground=GetForegroundWindow()==w};
 }
 static void Key(byte key) {
  keybd_event(0x5b,0,0,UIntPtr.Zero); keybd_event(key,0,0,UIntPtr.Zero);
  Thread.Sleep(80); keybd_event(key,0,2,UIntPtr.Zero); keybd_event(0x5b,0,2,UIntPtr.Zero);
  Thread.Sleep(300);
 }
 static void Drag(int x,int y,int endX,int endY) {
  SetCursorPos(x,y);Thread.Sleep(150);mouse_event(2,0,0,0,UIntPtr.Zero);Thread.Sleep(150);
  for(int i=1;i<=10;i++){SetCursorPos(x+(endX-x)*i/10,y+(endY-y)*i/10);Thread.Sleep(80);}
  mouse_event(4,0,0,0,UIntPtr.Zero);Thread.Sleep(300);
 }
 public static object Run() {
  var p=Process.Start("notepad.exe"); p.WaitForInputIdle(); Thread.Sleep(500);
  IntPtr w=p.MainWindowHandle; var cases=new List<object>();
  foreach(int width in new int[]{400,480}) {
   foreach(int steps in new int[]{1,4,10}) {
    foreach(int startX in new int[]{20,70,150,200,600,660}) {
     ShowWindow(w,9); MoveWindow(w,100,100,width,300,true); SetForegroundWindow(w); Thread.Sleep(200);
     Key(0x26);
     SetCursorPos(startX,14);Thread.Sleep(100);mouse_event(2,0,0,0,UIntPtr.Zero);Thread.Sleep(100);
     for(int i=1;i<=steps;i++){SetCursorPos(startX+(300-startX)*i/steps,14+186*i/steps);Thread.Sleep(80);}
     mouse_event(4,0,0,0,UIntPtr.Zero);Thread.Sleep(300);
     cases.Add(Capture(w,"width-"+width+"-steps-"+steps+"-anchor-"+startX));
    }
   }
  }
  p.Kill();
  return new {os=Environment.OSVersion.VersionString,cases=cases};
 }
}
'@
Add-Type -AssemblyName System.Web.Extensions
$json = New-Object System.Web.Script.Serialization.JavaScriptSerializer
$result = $json.Serialize([PlacementProbe]::Run())
[IO.File]::WriteAllText('A:\maxdrag.json', $result)
} catch { $_ | Out-File A:\error.txt; throw }
