#pragma once

#include <QTabBar>
#include <QTabWidget>

class GroupTabWidget final : public QTabWidget {
    class GroupTabBar final : public QTabBar {
    public:
        using QTabBar::QTabBar;

    protected:
        QSize tabSizeHint(int index) const override {
            auto size = QTabBar::tabSizeHint(index);
            // Qt subtracts theme padding before painting. Leave three logical pixels
            // above and below the text itself for descenders at fractional scales.
            size.rheight() += 6;
            return size;
        }
    };

public:
    explicit GroupTabWidget(QWidget *parent = nullptr) : QTabWidget(parent) {
        setTabBar(new GroupTabBar(this));
    }
};
