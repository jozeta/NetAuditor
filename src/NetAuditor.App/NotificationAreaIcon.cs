using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Microsoft.UI.Xaml;

namespace NetAuditor.App;

/// <summary>
/// The notification-area icon (Shell_NotifyIcon). Left click or "Open" shows the window; "Exit"
/// closes the app. The icon is re-added when Explorer restarts (TaskbarCreated). Its only message is
/// a quiet, informational notification (no sound, no buttons); it never asks anything.
/// </summary>
public sealed unsafe partial class NotificationAreaIcon : IDisposable
{
    private const uint CallbackMessage = 0x8000 + 1; // WM_APP + 1
    private const uint IconId = 1;
    private const int MenuOpen = 1, MenuExit = 2;
    private readonly nint _hwnd;
    private readonly nint _icon;
    private readonly string _tooltip;
    private readonly uint _taskbarCreated;
    private GCHandle _self;
    private bool _disposed;

    public event EventHandler? OpenRequested;
    public event EventHandler? ExitRequested;

    public NotificationAreaIcon(Window window, string tooltip, string iconPath)
    {
        _hwnd = WinRT.Interop.WindowNative.GetWindowHandle(window);
        _tooltip = tooltip;
        _icon = Native.LoadImageW(0, iconPath, 1 /* IMAGE_ICON */, 16, 16, 0x10 /* LR_LOADFROMFILE */);
        if (_icon == 0) throw new InvalidOperationException($"The icon {iconPath} could not be loaded (error {Marshal.GetLastPInvokeError()}).");
        _taskbarCreated = Native.RegisterWindowMessageW("TaskbarCreated");
        _self = GCHandle.Alloc(this);
        if (!Native.SetWindowSubclass(_hwnd, &SubclassProc, 1, GCHandle.ToIntPtr(_self)))
        {
            _self.Free();
            throw new InvalidOperationException("The window could not be subclassed for the notification icon.");
        }
        if (!Add()) throw new InvalidOperationException("Shell_NotifyIcon failed.");
    }

    private bool Add()
    {
        var data = NewData();
        data.uFlags = 0x1 | 0x2 | 0x4 | 0x80; // NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP
        data.uCallbackMessage = CallbackMessage;
        data.hIcon = _icon;
        SetTip(ref data, _tooltip);
        if (!Native.Shell_NotifyIconW(0 /* NIM_ADD */, ref data)) return false;
        data.uVersion = 4; // NOTIFYICON_VERSION_4
        return Native.Shell_NotifyIconW(4 /* NIM_SETVERSION */, ref data);
    }

    /// <summary>Shows a quiet informational notification. Text is cut to the shell's limits.</summary>
    public void Notify(string title, string text)
    {
        if (_disposed) return;
        var data = NewData();
        data.uFlags = 0x10; // NIF_INFO
        data.dwInfoFlags = 0x1 | 0x10; // NIIF_INFO | NIIF_NOSOUND
        var titleSpan = new Span<char>(Unsafe.AsPointer(ref data.szInfoTitle[0]), 64);
        titleSpan.Clear();
        title.AsSpan(0, Math.Min(title.Length, 63)).CopyTo(titleSpan);
        var textSpan = new Span<char>(Unsafe.AsPointer(ref data.szInfo[0]), 256);
        textSpan.Clear();
        text.AsSpan(0, Math.Min(text.Length, 255)).CopyTo(textSpan);
        Native.Shell_NotifyIconW(1 /* NIM_MODIFY */, ref data);
    }

    private NOTIFYICONDATAW NewData() => new() { cbSize = (uint)sizeof(NOTIFYICONDATAW), hWnd = _hwnd, uID = IconId };

    private static void SetTip(ref NOTIFYICONDATAW data, string text)
    {
        var span = new Span<char>(Unsafe.AsPointer(ref data.szTip[0]), 128);
        span.Clear();
        text.AsSpan(0, Math.Min(text.Length, 127)).CopyTo(span);
    }

    [UnmanagedCallersOnly]
    private static nint SubclassProc(nint hwnd, uint msg, nint wParam, nint lParam, nuint id, nint refData)
    {
        if (GCHandle.FromIntPtr(refData).Target is NotificationAreaIcon self)
        {
            try
            {
                if (msg == CallbackMessage) self.OnCallback((uint)(lParam & 0xFFFF), (short)(wParam & 0xFFFF), (short)((wParam >> 16) & 0xFFFF));
                else if (msg == self._taskbarCreated && self._taskbarCreated != 0) self.Add();
            }
            catch (Exception)
            {
                // Never let an exception cross into the window procedure: it would end the process.
            }
        }
        return Native.DefSubclassProc(hwnd, msg, wParam, lParam);
    }

    private void OnCallback(uint ev, int x, int y)
    {
        const uint WM_LBUTTONUP = 0x0202, WM_CONTEXTMENU = 0x007B, NIN_SELECT = 0x0400, NIN_KEYSELECT = 0x0401;
        if (ev is WM_LBUTTONUP or NIN_SELECT or NIN_KEYSELECT) OpenRequested?.Invoke(this, EventArgs.Empty);
        else if (ev == WM_CONTEXTMENU) ShowMenu(x, y);
    }

    private void ShowMenu(int x, int y)
    {
        nint menu = Native.CreatePopupMenu();
        if (menu == 0) return;
        try
        {
            Native.AppendMenuW(menu, 0, MenuOpen, "Open");
            Native.AppendMenuW(menu, 0x800 /* MF_SEPARATOR */, 0, null);
            Native.AppendMenuW(menu, 0, MenuExit, "Exit");
            Native.SetForegroundWindow(_hwnd); // so the menu closes when focus moves away
            int choice = Native.TrackPopupMenu(menu, 0x100 /* TPM_RETURNCMD */ | 0x80 /* TPM_NONOTIFY */, x, y, 0, _hwnd, 0);
            if (choice == MenuOpen) OpenRequested?.Invoke(this, EventArgs.Empty);
            else if (choice == MenuExit) ExitRequested?.Invoke(this, EventArgs.Empty);
        }
        finally { Native.DestroyMenu(menu); }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        var data = NewData();
        Native.Shell_NotifyIconW(2 /* NIM_DELETE */, ref data);
        Native.RemoveWindowSubclass(_hwnd, &SubclassProc, 1);
        if (_self.IsAllocated) _self.Free();
        Native.DestroyIcon(_icon);
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct NOTIFYICONDATAW
    {
        public uint cbSize;
        public nint hWnd;
        public uint uID;
        public uint uFlags;
        public uint uCallbackMessage;
        public nint hIcon;
        public fixed char szTip[128];
        public uint dwState;
        public uint dwStateMask;
        public fixed char szInfo[256];
        public uint uVersion;
        public fixed char szInfoTitle[64];
        public uint dwInfoFlags;
        public Guid guidItem;
        public nint hBalloonIcon;
    }

    private static partial class Native
    {
        [LibraryImport("shell32.dll", EntryPoint = "Shell_NotifyIconW")]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static partial bool Shell_NotifyIconW(uint message, ref NOTIFYICONDATAW data);

        [LibraryImport("comctl32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static partial bool SetWindowSubclass(nint hwnd, delegate* unmanaged<nint, uint, nint, nint, nuint, nint, nint> proc, nuint id, nint refData);

        [LibraryImport("comctl32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static partial bool RemoveWindowSubclass(nint hwnd, delegate* unmanaged<nint, uint, nint, nint, nuint, nint, nint> proc, nuint id);

        [LibraryImport("comctl32.dll")]
        public static partial nint DefSubclassProc(nint hwnd, uint msg, nint wParam, nint lParam);

        [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
        public static partial nint LoadImageW(nint instance, string name, uint type, int cx, int cy, uint flags);

        [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16)]
        public static partial uint RegisterWindowMessageW(string name);

        [LibraryImport("user32.dll")]
        public static partial nint CreatePopupMenu();

        [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static partial bool AppendMenuW(nint menu, uint flags, nuint id, string? text);

        [LibraryImport("user32.dll")]
        public static partial int TrackPopupMenu(nint menu, uint flags, int x, int y, int reserved, nint hwnd, nint rect);

        [LibraryImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static partial bool DestroyMenu(nint menu);

        [LibraryImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static partial bool SetForegroundWindow(nint hwnd);

        [LibraryImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static partial bool DestroyIcon(nint icon);
    }
}
