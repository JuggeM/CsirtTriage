using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Shapes;
using CsirtTriage.Core.Reporting;

namespace CsirtTriage.WPF.Views;

/// <summary>
/// Draws a <see cref="LateralGraph"/> with WPF shapes: the same layout and colours as the SVG
/// in the HTML report. Hover a line or a box for its evidence. <see cref="RenderPng"/> gives the
/// picture for the Word and RTF exports.
/// </summary>
public sealed class LateralGraphView : Canvas
{
    public static readonly DependencyProperty GraphProperty = DependencyProperty.Register(
        nameof(Graph), typeof(LateralGraph), typeof(LateralGraphView),
        new PropertyMetadata(null, (d, _) => ((LateralGraphView)d).Rebuild()));

    public LateralGraph? Graph
    {
        get => (LateralGraph?)GetValue(GraphProperty);
        set => SetValue(GraphProperty, value);
    }

    private static readonly FontFamily Font = new("Segoe UI");

    private void Rebuild()
    {
        Children.Clear();
        var g = Graph;
        if (g == null || g.IsEmpty) { Width = Height = 0; return; }
        Draw(this, g);
    }

    private static Brush Brush(string hex)
    {
        var b = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        b.Freeze();
        return b;
    }

    private static Point P(LateralGraph.Pt p) => new(p.X, p.Y);

    private static void Draw(Canvas c, LateralGraph g)
    {
        c.Width = g.Width;
        c.Height = g.Height;
        c.Background = Brushes.White;
        var dash = new DoubleCollection { 3, 2 };

        foreach (var e in g.Edges)
        {
            var (color, dashed) = LinkKinds.Style(e.LinkKind);
            var stroke = Brush(color);
            var fig = new PathFigure { StartPoint = P(e.Path[0]), IsFilled = false };
            fig.Segments.Add(new PolyBezierSegment(e.Path.Skip(1).Select(P), true));
            var line = new System.Windows.Shapes.Path
            {
                Data = new PathGeometry(new[] { fig }),
                Stroke = stroke,
                StrokeThickness = Math.Min(4, 1.8 + Math.Log10(Math.Max(1, e.Count))),
                ToolTip = e.Tooltip,
            };
            if (dashed) line.StrokeDashArray = dash;
            c.Children.Add(line);
            c.Children.Add(new Polygon { Points = new PointCollection(e.Arrow.Select(P)), Fill = stroke, ToolTip = e.Tooltip });
        }
        foreach (var e in g.Edges.Where(e => e.Label.Length > 0))
        {
            double lw = LateralGraph.LabelWidth(e.Label);
            var box = new Border
            {
                Width = lw, Height = 16, CornerRadius = new CornerRadius(3),
                Background = new SolidColorBrush(Color.FromArgb(235, 255, 255, 255)),
                BorderBrush = Brush(LinkKinds.Style(e.LinkKind).Color), BorderThickness = new Thickness(0.8),
                ToolTip = e.Tooltip,
                Child = new TextBlock
                {
                    Text = e.Label, FontFamily = Font, FontSize = 10.5, Foreground = Brush("#333333"),
                    HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center,
                },
            };
            SetLeft(box, e.LabelAt.X - lw / 2); SetTop(box, e.LabelAt.Y - 8);
            c.Children.Add(box);
        }
        foreach (var n in g.Nodes)
        {
            var (fill, stroke) = LateralGraph.NodeStyle(n.Kind);
            var rect = new Rectangle
            {
                Width = n.W, Height = n.H, RadiusX = 7, RadiusY = 7,
                Fill = Brush(fill), Stroke = Brush(stroke), StrokeThickness = 1.6,
                ToolTip = $"{n.Id} — {LateralGraph.NodeKindLabel(n.Kind)}",
            };
            if (n.Kind == "External") rect.StrokeDashArray = new DoubleCollection { 3, 2 };
            SetLeft(rect, n.X); SetTop(rect, n.Y);
            c.Children.Add(rect);
            AddText(c, n.Label, n.X + 10, n.Y + 5, 13, "#1F1F1F", FontWeights.SemiBold, n.W - 16);
            AddText(c, n.Sub, n.X + 10, n.Y + 24, 10.5, "#555555", FontWeights.Normal, n.W - 16);
        }

        // Legend: link types, then host types
        double x = 24, y = g.LegendY + 14;
        foreach (var k in g.KindsUsed)
        {
            var (color, dashed) = LinkKinds.Style(k);
            double tw = k.Length * 6.4;
            if (x + 34 + tw > g.Width - 24) { x = 24; y += 20; }
            var l = new Line { X1 = x, Y1 = y, X2 = x + 26, Y2 = y, Stroke = Brush(color), StrokeThickness = 2.6 };
            if (dashed) l.StrokeDashArray = dash;
            c.Children.Add(l);
            AddText(c, k, x + 32, y - 8, 11, "#333333", FontWeights.Normal, 0);
            x += 32 + tw + 18;
        }
        x = 24; y += 22;
        foreach (var k in g.NodeKindsUsed)
        {
            var (fill, stroke) = LateralGraph.NodeStyle(k);
            var label = LateralGraph.NodeKindLabel(k);
            var r = new Rectangle { Width = 22, Height = 14, RadiusX = 3, RadiusY = 3, Fill = Brush(fill), Stroke = Brush(stroke) };
            if (k == "External") r.StrokeDashArray = new DoubleCollection { 2, 1 };
            SetLeft(r, x); SetTop(r, y - 7);
            c.Children.Add(r);
            AddText(c, label, x + 28, y - 8, 11, "#333333", FontWeights.Normal, 0);
            x += 28 + label.Length * 6.4 + 18;
        }
        if (g.HostsWithoutLinks > 0)
            AddText(c, $"{g.HostsWithoutLinks} host(s) without links not shown", x, y - 8, 11, "#777777", FontWeights.Normal, 0);
    }

    private static void AddText(Canvas c, string text, double x, double y, double size, string color, FontWeight weight, double maxWidth)
    {
        var t = new TextBlock { Text = text, FontFamily = Font, FontSize = size, FontWeight = weight, Foreground = Brush(color) };
        if (maxWidth > 0) { t.MaxWidth = maxWidth; t.TextTrimming = TextTrimming.CharacterEllipsis; }
        SetLeft(t, x); SetTop(t, y);
        c.Children.Add(t);
    }

    /// <summary>The drawing as a PNG at <paramref name="scale"/>× (for Word and RTF), or null when there are no links.</summary>
    public static byte[]? RenderPng(LateralGraph? g, double scale = 2)
    {
        if (g == null || g.IsEmpty) return null;
        var c = new Canvas();
        Draw(c, g);
        var size = new Size(g.Width, g.Height);
        c.Measure(size);
        c.Arrange(new Rect(size));
        c.UpdateLayout();
        var bmp = new RenderTargetBitmap((int)Math.Ceiling(g.Width * scale), (int)Math.Ceiling(g.Height * scale),
                                         96 * scale, 96 * scale, PixelFormats.Pbgra32);
        bmp.Render(c);
        var enc = new PngBitmapEncoder();
        enc.Frames.Add(BitmapFrame.Create(bmp));
        using var ms = new MemoryStream();
        enc.Save(ms);
        return ms.ToArray();
    }
}
