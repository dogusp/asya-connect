import QtQuick
import QtQuick.Shapes
import AsyaConnect

// Something goes on. It turns only while it is seen; the words beside it say what goes on.
Item {
    id: spinner

    implicitWidth: Theme.spinner
    implicitHeight: Theme.spinner
    Accessible.ignored: true

    Rectangle {
        anchors.fill: parent
        radius: width / 2
        color: Theme.transparent
        border.width: Theme.focusRing
        border.color: Theme.bstrong
    }
    Shape {
        anchors.fill: parent
        preferredRendererType: Shape.CurveRenderer
        ShapePath {
            strokeColor: Theme.accent
            strokeWidth: Theme.focusRing
            fillColor: Theme.transparent
            capStyle: ShapePath.RoundCap
            PathAngleArc {
                centerX: spinner.width / 2
                centerY: spinner.height / 2
                radiusX: (spinner.width - Theme.focusRing) / 2
                radiusY: radiusX
                startAngle: -90
                sweepAngle: 90
            }
        }
        RotationAnimator on rotation {
            from: 0
            to: 360
            duration: Theme.spinnerTurn
            loops: Animation.Infinite
            running: spinner.visible && spinner.Window.active
        }
    }
}
