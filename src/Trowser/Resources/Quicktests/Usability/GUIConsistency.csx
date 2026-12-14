// @title GUI Consistency
// @shadow light
// @effects none
// GUI consistency: census of fonts, colors, sizes, spacing, and image optimization

var url = await GetCurrentUrl();
var title = await GetTitle();
Log($"GUI consistency: {title}");
Log($"URL: {url}");
Log("");

Assert.Section("Visual Consistency & Image Optimization");
var consistency = await PrintConsistencyReport(includeDetails: true);
await AssertConsistent(consistency, logResults: false);