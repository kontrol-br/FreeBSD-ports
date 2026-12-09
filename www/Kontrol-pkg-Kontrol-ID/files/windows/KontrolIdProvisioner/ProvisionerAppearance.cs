using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;

namespace Kontrol.Identity.Provisioner
{
    internal sealed partial class ProvisionerForm
    {
        private static Color Navy { get { return SystemInformation.HighContrast ? SystemColors.Highlight : Color.FromArgb(16, 42, 67); } }
        private static Color Ink { get { return SystemInformation.HighContrast ? SystemColors.WindowText : Color.FromArgb(29, 48, 65); } }
        private static Color Muted { get { return SystemInformation.HighContrast ? SystemColors.WindowText : Color.FromArgb(74, 95, 112); } }
        private static Color Edge { get { return SystemInformation.HighContrast ? SystemColors.WindowText : Color.FromArgb(181, 195, 205); } }
        private static Color Paper { get { return SystemInformation.HighContrast ? SystemColors.Window : Color.White; } }
        private static Color Surface { get { return SystemInformation.HighContrast ? SystemColors.Window : Color.FromArgb(244, 247, 249); } }
        private static Color Accent { get { return SystemInformation.HighContrast ? SystemColors.Highlight : Color.FromArgb(186, 77, 12); } }
        private readonly TableLayoutPanel fields = new TableLayoutPanel();

        private void InitializeAppearance()
        {
            SuspendLayout();
            StartPosition = FormStartPosition.CenterScreen;
            AutoScaleDimensions = new SizeF(96, 96);
            AutoScaleMode = AutoScaleMode.Dpi;
            FormBorderStyle = FormBorderStyle.FixedSingle;
            MaximizeBox = false;
            Font = new Font("Segoe UI", 9F);
            ForeColor = Ink;
            BackColor = Paper;
            ClientSize = new Size(476, 570);
            AutoScroll = true;

            fields.Dock = DockStyle.Top;
            fields.AutoSize = true;
            fields.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            fields.ColumnCount = 2;
            fields.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));
            fields.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));
            fields.Padding = new Padding(20, 12, 20, 8);
            fields.TabIndex = 0;
            Controls.Add(fields);
            Controls.Add(CreateHeader());

            AddField(appliance, "Endereço HTTPS do Kontrol", 0, 0, 2);
            packageStatus.Text = packageConfiguration == null
                ? "Baixe o Provisioner na WebGUI do Kontrol-ID para incorporar a CA."
                : "CA do Kontrol incorporada. Autorização pela API segura.";
            AddNote(packageStatus, 2, packageConfiguration == null ? Accent : Muted);

            AddField(username, "Administrador do Kontrol", 0, 3, 1);
            password.UseSystemPasswordChar = true;
            AddField(password, "Senha", 1, 3, 1);
            stationId.MaxLength = 64;
            AddField(stationId, "ID administrativo (opcional) — exemplo: nome.sobrenome", 0, 5, 2);
            stationId.AccessibleName = "ID administrativo";
            stationComment.MaxLength = 240;
            AddField(stationComment, "Comentário da estação (uma linha)", 0, 7, 2);
            AddNote(new Label { Text = "ID só nos modos com identificação. Em branco, vale a identidade atual." }, 9, Muted);

            install.Text = "Autorizar e configurar";
            remove.Text = "Remover configuração";
            Place(install, 0, 10, 1, new Padding(0, 7, 5, 8));
            Place(remove, 1, 10, 1, new Padding(5, 7, 0, 8));

            log.Multiline = true;
            log.ReadOnly = true;
            log.ScrollBars = ScrollBars.Vertical;
            log.Font = new Font("Consolas", 8.5F);
            log.AccessibleName = "Atividade";
            Place(Caption("Atividade"), 0, 11, 2, new Padding(0, 2, 0, 3));
            Place(new FieldFrame(log) { Height = 62 }, 0, 12, 2, Padding.Empty);
            AddNote(stationStatus, 13, Muted);
            AddNote(validity, 14, Muted);
            renew.Text = "Renovar certificado";
            Place(renew, 0, 15, 2, new Padding(0, 5, 0, 0));

            var footer = new Label {
                Text = "2016–" + DateTime.Now.Year + " - Copyright - Kontrol Tecnologia EPP - Powered by KONTROL.",
                AutoSize = true, Font = new Font("Segoe UI", 8F),
                ForeColor = Muted, TextAlign = ContentAlignment.MiddleCenter
            };
            Place(footer, 0, 16, 2, new Padding(0, 9, 0, 4));
            ResumeLayout(true);
        }

        private Panel CreateHeader()
        {
            var header = new Panel { Dock = DockStyle.Top, Height = 66, Width = ClientSize.Width,
                BackColor = Navy, TabStop = false };
            Color titleColor = SystemInformation.HighContrast ? SystemColors.HighlightText : Color.White;
            header.Controls.Add(new Label { Text = "Kontrol-ID Provisioner", AutoSize = true,
                Location = new Point(20, 7), Font = new Font("Segoe UI Semibold", 15F),
                ForeColor = titleColor });
            header.Controls.Add(new Label { Text = "Configuração segura da estação Windows", AutoSize = true,
                Location = new Point(21, 36), ForeColor = SystemInformation.HighContrast ? titleColor : Color.FromArgb(211, 225, 235) });
            header.Controls.Add(new Panel { Location = new Point(21, 63), Size = new Size(32, 3),
                BackColor = SystemInformation.HighContrast ? titleColor : Color.FromArgb(247, 104, 24) });
            header.Controls.Add(new PictureBox { Image = LoadLogo(), SizeMode = PictureBoxSizeMode.Zoom,
                Size = new Size(88, 26), Location = new Point(header.Width - 108, 20),
                Anchor = AnchorStyles.Top | AnchorStyles.Right, TabStop = false, AccessibleName = "Kontrol" });
            return header;
        }

        private static Label Caption(string text)
        {
            return new Label { Text = text, AutoSize = true, Font = new Font("Segoe UI Semibold", 9F), ForeColor = Ink };
        }

        private void Place(Control control, int column, int row, int span, Padding margin)
        {
            control.Dock = DockStyle.Fill;
            control.Margin = margin;
            control.TabIndex = row * 2 + column;
            fields.Controls.Add(control, column, row);
            fields.SetColumnSpan(control, span);
        }

        private void AddField(TextBox box, string caption, int column, int row, int span)
        {
            int left = column == 1 ? 5 : 0;
            int right = column == 0 && span == 1 ? 5 : 0;
            Place(Caption(caption), column, row, span, new Padding(left, 4, right, 3));
            box.AccessibleName = caption;
            Place(new FieldFrame(box), column, row + 1, span, new Padding(left, 0, right, 2));
        }

        private void AddNote(Label label, int row, Color color)
        {
            label.AutoSize = true;
            label.Font = new Font("Segoe UI", 8.5F);
            label.ForeColor = color;
            Place(label, 0, row, 2, new Padding(0, 2, 0, 3));
        }

        protected override void OnLoad(EventArgs e)
        {
            base.OnLoad(e);
            Rectangle workArea = Screen.FromControl(this).WorkingArea;
            int height = SizeFromClientSize(new Size(ClientSize.Width, fields.Bottom)).Height;
            Height = Math.Min(height, workArea.Height);
            if (StartPosition == FormStartPosition.CenterScreen)
                CenterToScreen();
        }

        // A shaped window also works on virtual or remote desktops with square system frames.
        protected override void OnSizeChanged(EventArgs e)
        {
            base.OnSizeChanged(e);
            if (Width < 32 || Height < 32 || WindowState == FormWindowState.Minimized) return;
            using (GraphicsPath contour = RoundedOutline(new RectangleF(0, 0, Width, Height), Font.Height * 0.67F))
                Region = SystemInformation.HighContrast ? null : new Region(contour);
        }

        private static GraphicsPath RoundedOutline(RectangleF rect, float radius)
        {
            var path = new GraphicsPath();
            float d = Math.Min(radius * 2, Math.Min(rect.Width, rect.Height));
            path.AddArc(rect.Left, rect.Top, d, d, 180, 90);
            path.AddArc(rect.Right - d, rect.Top, d, d, 270, 90);
            path.AddArc(rect.Right - d, rect.Bottom - d, d, d, 0, 90);
            path.AddArc(rect.Left, rect.Bottom - d, d, d, 90, 90);
            path.CloseFigure();
            return path;
        }

        private sealed class FieldFrame : Panel
        {
            private readonly TextBox editor;

            internal FieldFrame(TextBox box)
            {
                editor = box;
                DoubleBuffered = true;
                ResizeRedraw = true;
                Height = 30;
                Padding = new Padding(9, 5, 9, 5);
                TabStop = false;
                editor.BorderStyle = BorderStyle.None;
                editor.ForeColor = Ink;
                editor.BackColor = editor.ReadOnly ? Surface : Paper;
                editor.GotFocus += (s, e) => Invalidate();
                editor.LostFocus += (s, e) => Invalidate();
                editor.EnabledChanged += (s, e) => {
                    editor.BackColor = !editor.Enabled || editor.ReadOnly ? Surface : Paper;
                    Invalidate();
                };
                Controls.Add(editor);
            }

            protected override void OnLayout(LayoutEventArgs e)
            {
                base.OnLayout(e);
                if (editor == null) return;
                int height = editor.Multiline ? Math.Max(1, ClientSize.Height - Padding.Vertical) : editor.PreferredHeight;
                editor.SetBounds(Padding.Left, (ClientSize.Height - height) / 2,
                    Math.Max(1, ClientSize.Width - Padding.Horizontal), height);
            }

            protected override void OnPaint(PaintEventArgs e)
            {
                base.OnPaint(e);
                if (Width < 3 || Height < 3) return;
                float unit = e.Graphics.DpiX / 96F;
                float line = editor.Focused ? 2 * unit : unit;
                e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
                using (GraphicsPath path = RoundedOutline(new RectangleF(line / 2, line / 2, Width - line, Height - line), 6 * unit))
                using (var fill = new SolidBrush(editor.BackColor))
                using (var pen = new Pen(editor.Focused ? Accent : Edge, line)) {
                    e.Graphics.FillPath(fill, path);
                    e.Graphics.DrawPath(pen, path);
                }
            }
        }

        private sealed class ActionButton : Button
        {
            private readonly bool primary;
            private bool spaceDown;
            internal ActionButton(bool primaryAction)
            {
                primary = primaryAction;
                FlatStyle = FlatStyle.Flat;
                FlatAppearance.BorderSize = 0;
                DoubleBuffered = true;
                Height = 34;
                Font = new Font("Segoe UI Semibold", 9F);
            }

            protected override void OnKeyDown(KeyEventArgs e)
            {
                base.OnKeyDown(e);
                if (e.KeyCode == Keys.Space) { spaceDown = true; Invalidate(); }
            }

            protected override void OnKeyUp(KeyEventArgs e)
            {
                base.OnKeyUp(e);
                if (e.KeyCode == Keys.Space) { spaceDown = false; Invalidate(); }
            }

            protected override void OnLostFocus(EventArgs e)
            {
                spaceDown = false;
                base.OnLostFocus(e);
            }

            protected override void OnPaint(PaintEventArgs e)
            {
                if (Width < 3 || Height < 3) return;
                float unit = e.Graphics.DpiX / 96F;
                e.Graphics.Clear(Parent.BackColor);
                e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
                bool hot = Enabled && ClientRectangle.Contains(PointToClient(MousePosition));
                Color fill = !Enabled ? Surface : primary ? Navy : Paper;
                Color text = !Enabled ? SystemColors.GrayText : primary ? SystemColors.HighlightText : Ink;
                if (!SystemInformation.HighContrast) {
                    if (!Enabled && primary) {
                        fill = Color.FromArgb(218, 228, 236);
                        text = Muted;
                    } else if (Enabled && (spaceDown || (hot && Capture && MouseButtons == MouseButtons.Left))) {
                        fill = primary ? Color.FromArgb(9, 31, 51) : Color.FromArgb(224, 233, 239);
                    } else if (hot) {
                        fill = primary ? Color.FromArgb(32, 67, 96) : Surface;
                    }
                }
                Color stroke = Enabled && primary ? fill : Edge;
                using (var path = RoundedOutline(new RectangleF(unit / 2, unit / 2, Width - unit, Height - unit), 7 * unit))
                using (var brush = new SolidBrush(fill))
                using (var pen = new Pen(stroke, unit)) {
                    e.Graphics.FillPath(brush, path);
                    e.Graphics.DrawPath(pen, path);
                }
                TextRenderer.DrawText(e.Graphics, Text, Font, ClientRectangle, text,
                    TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine);
                if (Focused && ShowFocusCues)
                    ControlPaint.DrawFocusRectangle(e.Graphics, Rectangle.Inflate(ClientRectangle, -(int)(5 * unit), -(int)(4 * unit)), text, fill);
            }
        }
    }
}
