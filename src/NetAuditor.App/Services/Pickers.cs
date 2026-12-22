using Microsoft.Windows.Storage.Pickers;

namespace NetAuditor.App.Services;

/// <summary>
/// File and folder pickers through the Windows App SDK (Microsoft.Windows.Storage.Pickers), which is made for
/// unpackaged desktop apps: the older Windows.Storage.Pickers can fail with E_FAIL there. Each returns a path,
/// or null when the user cancels.
/// </summary>
public static class Pickers
{
    private static Microsoft.UI.WindowId Owner => (MainWindow.Instance ?? throw new InvalidOperationException("No main window.")).AppWindow.Id;

    public static async Task<string?> FolderAsync()
    {
        var picker = new FolderPicker(Owner) { SuggestedStartLocation = PickerLocationId.DocumentsLibrary };
        var result = await picker.PickSingleFolderAsync();
        return result?.Path;
    }

    public static async Task<string?> SaveFileAsync(string suggestedName, string typeName, string extension)
    {
        var picker = new FileSavePicker(Owner) { SuggestedStartLocation = PickerLocationId.DocumentsLibrary, SuggestedFileName = suggestedName };
        picker.FileTypeChoices.Add(typeName, [extension]);
        var result = await picker.PickSaveFileAsync();
        return result?.Path;
    }

    public static async Task<string?> OpenFileAsync(params string[] extensions)
    {
        var picker = new FileOpenPicker(Owner) { SuggestedStartLocation = PickerLocationId.Downloads };
        foreach (var e in extensions) picker.FileTypeFilter.Add(e);
        var result = await picker.PickSingleFileAsync();
        return result?.Path;
    }
}
